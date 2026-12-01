#!/usr/bin/env python3
"""
PixelOS 17 Portable Desktop Launcher & Performance Control Center
Zero-install portable GUI built for Intel Core i5-3475S + Intel HD 2500.
Manages Android Emulator (ARM64 Ranchu), ADB post-boot mods, Scrcpy mirroring,
Drag-and-Drop APK/APKS/XAPK installation, GSF ID extraction, and +10GB sparse expansion.
"""
from __future__ import annotations

from collections import deque
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import queue
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox
import webbrowser
import zipfile

import customtkinter as ctk

try:
    import windnd  # type: ignore
    HAS_WINDND = True
except Exception:
    HAS_WINDND = False


# ==============================================================================
# Portable Path Resolution & Persistent Config
# ==============================================================================
def get_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


BASE_DIR = get_base_dir()
CONFIG_PATH = BASE_DIR / "config.json"
EMULATOR_DIR = BASE_DIR / "emulator"
EMULATOR_EXE = EMULATOR_DIR / "emulator.exe"
QEMU_AARCH64_EXE = EMULATOR_DIR / "qemu" / "windows-x86_64" / "qemu-system-aarch64.exe"
QEMU_AARCH64_HEADLESS_EXE = EMULATOR_DIR / "qemu" / "windows-x86_64" / "qemu-system-aarch64-headless.exe"
ADB_EXE = EMULATOR_DIR / "platform-tools" / "adb.exe"
ROM_DATA_DIR = BASE_DIR / "rom_data"
AVD_DIR = BASE_DIR / "avd"
DATA_DIR = BASE_DIR / "data"
SCRCPY_EXE = BASE_DIR / "tools" / "scrcpy" / "scrcpy.exe"
KSU_APK = BASE_DIR / "tools" / "apk" / "KernelSU.apk"
SCREENSHOT_DIR = BASE_DIR / "screenshots"
RECORDING_DIR = BASE_DIR / "recordings"
EXPAND_PENDING_FLAG = ROM_DATA_DIR / ".expand_userdata_pending"

HOST_CPU_MAX = max(1, os.cpu_count() or 4)
DEFAULT_CORES = min(4, HOST_CPU_MAX)

RESOLUTION_PRESETS: dict[str, tuple[int, int, int] | None] = {
    "Native / Default": None,
    "720x1600 (HD+ Siêu mượt)": (720, 1600, 320),
    "1080x2400 (FHD+)": (1080, 2400, 420),
    "1280x720 (Ngang / Tablet)": (1280, 720, 240),
    "Custom": (1080, 2400, 420),
}

DEFAULT_CONFIG: dict = {
    "cpu_cores": DEFAULT_CORES,
    "ram_mb": 3072,
    "resolution_preset": "Native / Default",
    "custom_width": 1080,
    "custom_height": 2400,
    "custom_dpi": 420,
    "root_mode": "ksu",
    "ui_boost": True,
    "watchdog_enabled": True,
    "auto_scrcpy": True,
    "scrcpy_no_audio": True,
    "dns_server": "8.8.8.8,1.1.1.1",
    "show_boot_anim": False,
    "show_qemu_window": False,
    "cpu_max": True,
    "verbose_kmsg": True,
    "selinux_permissive": True,
    "qemu_profile": "virt_minimal",
    "scrcpy_bitrate": "8M",
    "scrcpy_max_fps": 60,
}

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
CREATE_NEW_CONSOLE = 0x00000010 if sys.platform == "win32" else 0


def read_rom_api_level() -> str:
    build_prop = ROM_DATA_DIR / "build.prop"
    if build_prop.is_file():
        try:
            for line in build_prop.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("ro.build.version.sdk="):
                    val = line.split("=", 1)[1].strip()
                    if val.isdigit() and int(val) >= 30:
                        return val
        except Exception:
            pass
    return "37"


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_PATH.is_file():
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                cfg.update(loaded)
        except Exception:
            pass
    cfg["cpu_cores"] = max(1, min(HOST_CPU_MAX, int(cfg.get("cpu_cores", DEFAULT_CORES))))
    cfg["ram_mb"] = max(2048, min(16384, int(cfg.get("ram_mb", 3072))))
    return cfg


def save_config(cfg: dict) -> None:
    tmp_path = CONFIG_PATH.with_suffix(".tmp")
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, CONFIG_PATH)
    except Exception:
        pass


# ==============================================================================
# Windows Job Object (Anti-Zombie Child Process Guard)
# ==============================================================================
class Win32JobGuard:
    """Assigns spawned VM/Scrcpy processes to a Kill-On-Close Job Object on Windows."""

    def __init__(self) -> None:
        self.job_handle = None
        if sys.platform != "win32":
            return
        try:
            kernel32 = ctypes.windll.kernel32
            self.job_handle = kernel32.CreateJobObjectW(None, None)
            if not self.job_handle:
                return

            class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class IO_COUNTERS(ctypes.Structure):
                _fields_ = [(name, ctypes.c_uint64) for name in (
                    "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                    "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
                )]

            class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            kernel32.SetInformationJobObject(
                self.job_handle,
                9,  # JobObjectExtendedLimitInformation
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
        except Exception:
            self.job_handle = None

    def assign(self, proc: subprocess.Popen | None) -> None:
        if sys.platform != "win32" or not self.job_handle or not proc:
            return
        try:
            handle = getattr(proc, "_handle", None)
            if handle:
                ctypes.windll.kernel32.AssignProcessToJobObject(self.job_handle, int(handle))
        except Exception:
            pass

    def close(self) -> None:
        if sys.platform == "win32" and self.job_handle:
            try:
                ctypes.windll.kernel32.CloseHandle(self.job_handle)
            except Exception:
                pass
            self.job_handle = None


def set_ntfs_sparse_and_extend(file_path: Path, add_bytes: int) -> int:
    """Marks file as NTFS sparse via Win32 DeviceIoControl and appends virtual bytes."""
    if sys.platform == "win32":
        GENERIC_WRITE = 0x40000000
        OPEN_EXISTING = 3
        FILE_ATTRIBUTE_NORMAL = 0x80
        FSCTL_SET_SPARSE = 0x000900C4
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.CreateFileW(
            str(file_path), GENERIC_WRITE, 0, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None
        )
        if handle != wintypes.HANDLE(-1).value:
            try:
                bytes_ret = wintypes.DWORD(0)
                kernel32.DeviceIoControl(
                    handle, FSCTL_SET_SPARSE, None, 0, None, 0, ctypes.byref(bytes_ret), None
                )
            finally:
                kernel32.CloseHandle(handle)

    with open(file_path, "r+b") as f:
        f.seek(0, os.SEEK_END)
        current = f.tell()
        target = current + add_bytes
        f.truncate(target)
        return target


def kill_process_tree(pid: int) -> None:
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                creationflags=CREATE_NO_WINDOW,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        except Exception:
            pass


def is_process_running_windows(image_name: str) -> bool:
    if sys.platform != "win32":
        return False
    try:
        res = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {image_name}", "/NH"],
            creationflags=CREATE_NO_WINDOW,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return image_name.lower() in (res.stdout or "").lower()
    except Exception:
        return False


# ==============================================================================
# Main Desktop Application
# ==============================================================================
class PixelOSLauncherApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("PixelOS 17 Portable — Control & Performance Studio")
        self.geometry("1040x730")
        self.minsize(920, 660)

        self.cfg = load_config()
        self.job_guard = Win32JobGuard()
        self.ui_queue: queue.Queue = queue.Queue()

        self.emulator_proc: subprocess.Popen | None = None
        self.scrcpy_proc: subprocess.Popen | None = None
        self.record_proc: subprocess.Popen | None = None

        self.vm_state = "idle"  # idle | booting_kernel | starting_services | ready | stopping | error
        self.boot_start_time: float | None = None
        self.active_adb_serial: str = "emulator-5554"
        self.stop_requested = threading.Event()
        self.apk_queue_items: list[dict] = []
        self.apk_installing = False
        self.nav_gesture_mode = True
        self.is_recording = False

        self._build_ui()
        self._apply_config_to_ui()
        self._schedule_ui_pump()
        self._start_watchdog_thread()
        self.protocol("WM_DELETE_WINDOW", self._on_app_close)

    # --------------------------------------------------------------------------
    # UI Construction
    # --------------------------------------------------------------------------
    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Header Strip
        header = ctk.CTkFrame(self, corner_radius=0, height=56, fg_color="#0F172A")
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            header,
            text="PixelOS 17 Portable Studio",
            font=ctk.CTkFont(family="Segoe UI", size=18, weight="bold"),
            text_color="#F8FAFC",
        ).grid(row=0, column=0, padx=18, pady=12, sticky="w")

        self.root_path_label = ctk.CTkLabel(
            header,
            text=f"Root: {BASE_DIR}",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color="#94A3B8",
        )
        self.root_path_label.grid(row=0, column=1, padx=8, sticky="w")

        self.header_action_btn = ctk.CTkButton(
            header,
            text="Khởi Chạy VM",
            width=145,
            height=34,
            fg_color="#2563EB",
            hover_color="#1D4ED8",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._toggle_vm,
        )
        self.header_action_btn.grid(row=0, column=2, padx=18, pady=10, sticky="e")

        # Main Tabview
        self.tabview = ctk.CTkTabview(self, corner_radius=10)
        self.tabview.grid(row=1, column=0, padx=14, pady=(10, 8), sticky="nsew")

        self.tab_control = self.tabview.add("1. Điều Khiển & Hiệu Năng")
        self.tab_apk = self.tabview.add("2. Cài Đặt APK (Kéo Thả)")
        self.tab_tools = self.tabview.add("3. Tiện Ích & Độ Chế")

        self._build_tab_control()
        self._build_tab_apk()
        self._build_tab_tools()

        # Bottom Status & Boot Telemetry Bar
        status_bar = ctk.CTkFrame(self, corner_radius=8, height=40, fg_color="#1E293B")
        status_bar.grid(row=2, column=0, padx=14, pady=(0, 12), sticky="ew")
        status_bar.grid_columnconfigure(1, weight=1)

        self.status_badge = ctk.CTkLabel(
            status_bar,
            text="TRẠNG THÁI: SẴN SÀNG (IDLE)",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color="#94A3B8",
        )
        self.status_badge.grid(row=0, column=0, padx=14, pady=8, sticky="w")

        self.scrcpy_badge = ctk.CTkLabel(
            status_bar,
            text="Scrcpy: Chưa kết nối",
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#94A3B8",
        )
        self.scrcpy_badge.grid(row=0, column=1, padx=12, pady=8, sticky="w")

        self.boot_timer_label = ctk.CTkLabel(
            status_bar,
            text="Boot Timer: 00:00.0",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color="#E2E8F0",
        )
        self.boot_timer_label.grid(row=0, column=2, padx=14, pady=8, sticky="e")

    def _build_tab_control(self) -> None:
        self.tab_control.grid_columnconfigure((0, 1), weight=1)
        self.tab_control.grid_rowconfigure(2, weight=1)

        # Left Panel: CPU, RAM, Resolution & DPI
        hw_frame = ctk.CTkFrame(self.tab_control, corner_radius=10)
        hw_frame.grid(row=0, column=0, padx=(6, 6), pady=6, sticky="nsew")
        hw_frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            hw_frame,
            text="Phần Cứng & Độ Phân Giải (i5-3475S)",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, columnspan=3, padx=14, pady=(12, 8), sticky="w")

        # CPU Slider
        ctk.CTkLabel(hw_frame, text="Số nhân CPU:").grid(row=1, column=0, padx=14, pady=6, sticky="w")
        self.cpu_val_label = ctk.CTkLabel(hw_frame, text="4 nhân", font=ctk.CTkFont(family="Consolas", weight="bold"))
        self.cpu_val_label.grid(row=1, column=2, padx=14, pady=6, sticky="e")
        self.cpu_slider = ctk.CTkSlider(
            hw_frame,
            from_=1,
            to=max(2, HOST_CPU_MAX),
            number_of_steps=max(1, HOST_CPU_MAX - 1),
            command=self._on_cpu_slider,
        )
        self.cpu_slider.grid(row=1, column=1, padx=8, pady=6, sticky="ew")

        # RAM Slider
        ctk.CTkLabel(hw_frame, text="Dung lượng RAM:").grid(row=2, column=0, padx=14, pady=6, sticky="w")
        self.ram_val_label = ctk.CTkLabel(hw_frame, text="3072 MB", font=ctk.CTkFont(family="Consolas", weight="bold"))
        self.ram_val_label.grid(row=2, column=2, padx=14, pady=6, sticky="e")
        self.ram_slider = ctk.CTkSlider(
            hw_frame,
            from_=2048,
            to=16384,
            number_of_steps=28,
            command=self._on_ram_slider,
        )
        self.ram_slider.grid(row=2, column=1, padx=8, pady=6, sticky="ew")

        # Resolution & DPI Preset
        ctk.CTkLabel(hw_frame, text="Độ phân giải:").grid(row=3, column=0, padx=14, pady=6, sticky="w")
        self.res_menu = ctk.CTkOptionMenu(
            hw_frame,
            values=list(RESOLUTION_PRESETS.keys()),
            command=self._on_res_preset_change,
        )
        self.res_menu.grid(row=3, column=1, columnspan=2, padx=(8, 14), pady=6, sticky="ew")

        # Custom W x H + DPI row
        custom_row = ctk.CTkFrame(hw_frame, fg_color="transparent")
        custom_row.grid(row=4, column=0, columnspan=3, padx=14, pady=(4, 10), sticky="ew")
        custom_row.grid_columnconfigure((0, 1, 2), weight=1)

        self.width_entry = ctk.CTkEntry(custom_row, placeholder_text="Width", width=74)
        self.width_entry.grid(row=0, column=0, padx=(0, 4), sticky="ew")
        self.height_entry = ctk.CTkEntry(custom_row, placeholder_text="Height", width=74)
        self.height_entry.grid(row=0, column=1, padx=4, sticky="ew")
        self.dpi_entry = ctk.CTkEntry(custom_row, placeholder_text="DPI", width=66)
        self.dpi_entry.grid(row=0, column=2, padx=4, sticky="ew")

        ctk.CTkButton(
            custom_row, text="Áp dụng ADB", width=95, command=self._apply_resolution_live
        ).grid(row=0, column=3, padx=4)
        ctk.CTkButton(
            custom_row,
            text="Reset Gốc",
            width=82,
            fg_color="#475569",
            hover_color="#334155",
            command=self._reset_resolution_default,
        ).grid(row=0, column=4, padx=(4, 0))

        # Right Panel: Root Mode & Turbo Tweaks
        mod_frame = ctk.CTkFrame(self.tab_control, corner_radius=10)
        mod_frame.grid(row=0, column=1, padx=(6, 6), pady=6, sticky="nsew")
        mod_frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            mod_frame,
            text="Chế Độ Root & Vũ Khí Độ Mượt (HD 2500)",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(12, 8), sticky="w")

        self.root_switch = ctk.CTkSegmentedButton(
            mod_frame,
            values=["Boot với KernelSU (Rooted)", "Boot Thường (Stock / No-KSU)"],
            command=self._on_root_mode_change,
        )
        self.root_switch.grid(row=1, column=0, padx=14, pady=(2, 10), sticky="ew")

        self.ui_boost_var = tk.BooleanVar(value=True)
        self.watchdog_var = tk.BooleanVar(value=True)
        self.auto_scrcpy_var = tk.BooleanVar(value=True)
        self.no_audio_var = tk.BooleanVar(value=False)
        self.show_boot_anim_var = tk.BooleanVar(value=False)
        self.show_qemu_var = tk.BooleanVar(value=False)
        self.cpu_max_var = tk.BooleanVar(value=True)
        self.verbose_kmsg_var = tk.BooleanVar(value=True)
        self.selinux_permissive_var = tk.BooleanVar(value=True)

        ctk.CTkSwitch(
            mod_frame,
            text="Siêu Mượt (Anim 0.25x, Tắt Blur, Fixed Performance)",
            variable=self.ui_boost_var,
            command=self._sync_ui_to_config,
        ).grid(row=2, column=0, padx=14, pady=3, sticky="w")

        ctk.CTkSwitch(
            mod_frame,
            text="Chống Treo & Watchdog (Giám sát QEMU + Scrcpy)",
            variable=self.watchdog_var,
            command=self._sync_ui_to_config,
        ).grid(row=3, column=0, padx=14, pady=3, sticky="w")

        ctk.CTkSwitch(
            mod_frame,
            text="Tự mở Scrcpy Direct3D H.264 ngay khi boot xong",
            variable=self.auto_scrcpy_var,
            command=self._sync_ui_to_config,
        ).grid(row=4, column=0, padx=14, pady=3, sticky="w")

        ctk.CTkSwitch(
            mod_frame,
            text="Tắt âm thanh Scrcpy (--no-audio, tránh vọng tiếng QEMU)",
            variable=self.no_audio_var,
            command=self._on_scrcpy_audio_switch,
        ).grid(row=5, column=0, padx=14, pady=3, sticky="w")

        ctk.CTkSwitch(
            mod_frame,
            text="Hiển thị Boot Animation (Tắt mặc định để boot nhanh)",
            variable=self.show_boot_anim_var,
            command=self._sync_ui_to_config,
        ).grid(row=6, column=0, padx=14, pady=3, sticky="w")

        ctk.CTkSwitch(
            mod_frame,
            text="Hiện cửa sổ QEMU gốc (Debug khi theo dõi boot)",
            variable=self.show_qemu_var,
            command=self._sync_ui_to_config,
        ).grid(row=7, column=0, padx=14, pady=3, sticky="w")

        ctk.CTkSwitch(
            mod_frame,
            text="Giả lập CPU -cpu max (ARMv8.x LSE/PAC/BTI cho Android 15-17)",
            variable=self.cpu_max_var,
            command=self._sync_ui_to_config,
        ).grid(row=8, column=0, padx=14, pady=3, sticky="w")

        ctk.CTkSwitch(
            mod_frame,
            text="Verbose Kernel & Init Logs (in log kernel/init live)",
            variable=self.verbose_kmsg_var,
            command=self._sync_ui_to_config,
        ).grid(row=9, column=0, padx=14, pady=3, sticky="w")

        ctk.CTkSwitch(
            mod_frame,
            text="SELinux Permissive (-selinux permissive cho Custom GSI)",
            variable=self.selinux_permissive_var,
            command=self._sync_ui_to_config,
        ).grid(row=10, column=0, padx=14, pady=(3, 6), sticky="w")

        qemu_row = ctk.CTkFrame(mod_frame, fg_color="transparent")
        qemu_row.grid(row=11, column=0, padx=14, pady=(2, 10), sticky="ew")
        qemu_row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(qemu_row, text="Hồ sơ QEMU:", width=90, anchor="w").grid(row=0, column=0, sticky="w")
        self.qemu_profile_menu = ctk.CTkOptionMenu(
            qemu_row,
            values=[
                "Virt Tối Giản (Khuyên dùng - WiFi + Âm thanh)",
                "Virt Chuẩn (Đủ PCI Audio/WiFi/Vsock)",
                "Ranchu Không PCI (Legacy -no-audio)",
            ],
            command=self._on_qemu_profile_change,
        )
        self.qemu_profile_menu.grid(row=0, column=1, padx=(6, 0), sticky="ew")

        # Quick Scrcpy & Capture Bar
        action_bar = ctk.CTkFrame(self.tab_control, corner_radius=10)
        action_bar.grid(row=1, column=0, columnspan=2, padx=6, pady=4, sticky="ew")

        self.btn_reopen_scrcpy = ctk.CTkButton(
            action_bar, text="Mở lại Scrcpy", width=115, command=self._launch_scrcpy_async
        )
        self.btn_reopen_scrcpy.pack(side="left", padx=(12, 6), pady=10)

        self.btn_scrcpy_audio = ctk.CTkButton(
            action_bar,
            text="Âm thanh Scrcpy: TẮT",
            width=160,
            fg_color="#475569",
            hover_color="#334155",
            command=self._toggle_scrcpy_audio_async,
        )
        self.btn_scrcpy_audio.pack(side="left", padx=6, pady=10)

        self.btn_screenshot = ctk.CTkButton(
            action_bar,
            text="Chụp Ảnh Màn Hình",
            width=140,
            fg_color="#0EA5E9",
            hover_color="#0284C7",
            command=self._take_screenshot_async,
        )
        self.btn_screenshot.pack(side="left", padx=6, pady=10)

        self.btn_record = ctk.CTkButton(
            action_bar,
            text="Quay Video (MP4)",
            width=135,
            fg_color="#475569",
            hover_color="#334155",
            command=self._toggle_recording_async,
        )
        self.btn_record.pack(side="left", padx=6, pady=10)

        ctk.CTkLabel(
            action_bar,
            text="ARM64 TCG · WiFi + VirtioSnd · -gpu swiftshader_indirect",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color="#94A3B8",
        ).pack(side="right", padx=14)

        # Live Telemetry Console
        self.console_box = ctk.CTkTextbox(
            self.tab_control,
            font=ctk.CTkFont(family="Consolas", size=12),
            activate_scrollbars=True,
        )
        self.console_box.grid(row=2, column=0, columnspan=2, padx=6, pady=(6, 4), sticky="nsew")
        self._log("PixelOS 17 Portable Studio đã sẵn sàng. Luôn giữ ổn định cho i5-3475S + Intel HD 2500.")

    def _build_tab_apk(self) -> None:
        self.tab_apk.grid_columnconfigure(0, weight=1)
        self.tab_apk.grid_rowconfigure(1, weight=1)

        self.drop_zone = ctk.CTkFrame(
            self.tab_apk,
            height=135,
            corner_radius=12,
            border_width=2,
            border_color="#3B82F6",
            fg_color="#0F172A",
        )
        self.drop_zone.grid(row=0, column=0, padx=8, pady=(8, 6), sticky="ew")
        self.drop_zone.grid_propagate(False)
        self.drop_zone.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self.drop_zone,
            text="Kéo thả file .APK / .APKS / .XAPK từ Windows Explorer vào đây",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#F8FAFC",
        ).grid(row=0, column=0, pady=(24, 4))

        ctk.CTkLabel(
            self.drop_zone,
            text="Hỗ trợ tự giải nén split APKs (.apks / .xapk) và cài hàng loạt qua adb install-multiple",
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
        ).grid(row=1, column=0, pady=(0, 10))

        btn_row = ctk.CTkFrame(self.drop_zone, fg_color="transparent")
        btn_row.grid(row=2, column=0, pady=(0, 12))
        ctk.CTkButton(btn_row, text="Chọn file APK / XAPK...", command=self._browse_apks).pack(side="left", padx=6)
        ctk.CTkButton(
            btn_row,
            text="Xóa danh sách xong",
            fg_color="#475569",
            hover_color="#334155",
            command=self._clear_done_apks,
        ).pack(side="left", padx=6)

        if HAS_WINDND and sys.platform == "win32":
            try:
                windnd.hook_dropfiles(self, func=self._on_windnd_drop)
            except Exception as exc:
                self._log(f"[WARN] Không thể móc windnd vào cửa sổ: {exc}")

        self.apk_progress = ctk.CTkProgressBar(self.tab_apk)
        self.apk_progress.set(0)
        self.apk_progress.grid(row=2, column=0, padx=8, pady=(4, 6), sticky="ew")

        self.apk_log_box = ctk.CTkTextbox(self.tab_apk, font=ctk.CTkFont(family="Consolas", size=12))
        self.apk_log_box.grid(row=1, column=0, padx=8, pady=6, sticky="nsew")

    def _build_tab_tools(self) -> None:
        self.tab_tools.grid_columnconfigure((0, 1), weight=1)
        self.tab_tools.grid_rowconfigure(1, weight=1)

        # Card 1: GSF ID Extractor
        gsf_card = ctk.CTkFrame(self.tab_tools, corner_radius=10)
        gsf_card.grid(row=0, column=0, padx=6, pady=6, sticky="nsew")
        gsf_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            gsf_card,
            text="Google Services Framework ID (GSF ID)",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(12, 4), sticky="w")
        ctk.CTkLabel(
            gsf_card,
            text="Trích xuất ID qua content query hoặc fallback đọc gservices.db để đăng ký Google Uncertified.",
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=420,
            justify="left",
        ).grid(row=1, column=0, padx=14, pady=(0, 8), sticky="w")

        self.gsf_entry = ctk.CTkEntry(
            gsf_card,
            placeholder_text="Nhấn 'Lấy GSF ID' khi máy ảo đã boot...",
            font=ctk.CTkFont(family="Consolas", size=13),
        )
        self.gsf_entry.grid(row=2, column=0, padx=14, pady=6, sticky="ew")

        gsf_btns = ctk.CTkFrame(gsf_card, fg_color="transparent")
        gsf_btns.grid(row=3, column=0, padx=14, pady=(4, 14), sticky="ew")
        ctk.CTkButton(gsf_btns, text="Lấy GSF ID", width=115, command=self._fetch_gsf_id_async).pack(side="left", padx=(0, 6))
        ctk.CTkButton(gsf_btns, text="Copy ID", width=95, command=self._copy_gsf_id).pack(side="left", padx=6)
        ctk.CTkButton(
            gsf_btns,
            text="Trang Đăng Ký Google",
            width=165,
            fg_color="#0EA5E9",
            hover_color="#0284C7",
            command=lambda: webbrowser.open("https://www.google.com/android/uncertified"),
        ).pack(side="left", padx=6)

        # Card 2: +10GB Sparse Userdata Expansion
        disk_card = ctk.CTkFrame(self.tab_tools, corner_radius=10)
        disk_card.grid(row=0, column=1, padx=6, pady=6, sticky="nsew")
        disk_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            disk_card,
            text="Mở Rộng Bộ Nhớ (+10GB Userspace Sparse)",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(12, 4), sticky="w")
        ctk.CTkLabel(
            disk_card,
            text="Nới rộng userdata.img dạng NTFS sparse (+10GB ảo, không tốn ổ cứng thật) và tự resize2fs bảo toàn 100% dữ liệu ở lần boot tới.",
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=420,
            justify="left",
        ).grid(row=1, column=0, padx=14, pady=(0, 8), sticky="w")

        self.userdata_info_label = ctk.CTkLabel(
            disk_card,
            text=self._describe_userdata(),
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#E2E8F0",
        )
        self.userdata_info_label.grid(row=2, column=0, padx=14, pady=6, sticky="w")

        ctk.CTkButton(
            disk_card,
            text="Mở Rộng +10GB Userspace Ngay",
            fg_color="#D97706",
            hover_color="#B45309",
            command=self._expand_userdata_10gb,
        ).grid(row=3, column=0, padx=14, pady=(4, 14), sticky="w")

        # Card 3: Dev Bonus Practical Tweaks
        bonus_card = ctk.CTkFrame(self.tab_tools, corner_radius=10)
        bonus_card.grid(row=1, column=0, columnspan=2, padx=6, pady=6, sticky="nsew")
        bonus_card.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkLabel(
            bonus_card,
            text="Khu Vực Sáng Tạo Của Dev — Tiện Ích Thực Chiến GSI",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, columnspan=2, padx=14, pady=(12, 8), sticky="w")

        ctk.CTkButton(
            bonus_card,
            text="Mở ADB Shell Nhanh (Console Riêng)",
            height=40,
            command=self._open_adb_shell_console,
        ).grid(row=1, column=0, padx=14, pady=8, sticky="ew")

        ctk.CTkButton(
            bonus_card,
            text="Gửi File PC -> /sdcard/Download",
            height=40,
            command=self._push_file_to_download_async,
        ).grid(row=1, column=1, padx=14, pady=8, sticky="ew")

        ctk.CTkButton(
            bonus_card,
            text="Dọn Dẹp RAM Máy Ảo Tức Thì (Trim + Drop Caches)",
            height=40,
            fg_color="#059669",
            hover_color="#047857",
            command=self._flush_vm_ram_async,
        ).grid(row=2, column=0, padx=14, pady=8, sticky="ew")

        ctk.CTkButton(
            bonus_card,
            text="Đổi Thanh Điều Hướng (Cử Chỉ <-> 3 Nút)",
            height=40,
            fg_color="#475569",
            hover_color="#334155",
            command=self._toggle_nav_bar_async,
        ).grid(row=2, column=1, padx=14, pady=8, sticky="ew")

    # --------------------------------------------------------------------------
    # Config & UI Binding
    # --------------------------------------------------------------------------
    def _apply_config_to_ui(self) -> None:
        self.cpu_slider.set(self.cfg["cpu_cores"])
        self.cpu_val_label.configure(text=f"{self.cfg['cpu_cores']} nhân")
        self.ram_slider.set(self.cfg["ram_mb"])
        self.ram_val_label.configure(text=f"{self.cfg['ram_mb']} MB")

        preset = self.cfg.get("resolution_preset", "Native / Default")
        if preset not in RESOLUTION_PRESETS:
            preset = "Native / Default"
        self.res_menu.set(preset)
        self._populate_res_entries(
            self.cfg.get("custom_width", 1080),
            self.cfg.get("custom_height", 2400),
            self.cfg.get("custom_dpi", 420),
        )

        root_label = (
            "Boot với KernelSU (Rooted)"
            if self.cfg.get("root_mode", "ksu") == "ksu"
            else "Boot Thường (Stock / No-KSU)"
        )
        self.root_switch.set(root_label)
        self.ui_boost_var.set(bool(self.cfg.get("ui_boost", True)))
        self.watchdog_var.set(bool(self.cfg.get("watchdog_enabled", True)))
        self.auto_scrcpy_var.set(bool(self.cfg.get("auto_scrcpy", True)))
        self.no_audio_var.set(bool(self.cfg.get("scrcpy_no_audio", True)))
        self.show_boot_anim_var.set(bool(self.cfg.get("show_boot_anim", False)))
        self.show_qemu_var.set(bool(self.cfg.get("show_qemu_window", False)))
        self.cpu_max_var.set(bool(self.cfg.get("cpu_max", True)))
        self.verbose_kmsg_var.set(bool(self.cfg.get("verbose_kmsg", True)))
        self.selinux_permissive_var.set(bool(self.cfg.get("selinux_permissive", True)))

        qemu_profile = self.cfg.get("qemu_profile", "virt_minimal")
        if qemu_profile == "ranchu_no_audio":
            profile_label = "Ranchu Không PCI (Legacy -no-audio)"
        elif qemu_profile == "virt_standard":
            profile_label = "Virt Chuẩn (Đủ PCI Audio/WiFi/Vsock)"
        else:
            profile_label = "Virt Tối Giản (Khuyên dùng - WiFi + Âm thanh)"
        self.qemu_profile_menu.set(profile_label)
        self._update_scrcpy_audio_btn()

    def _populate_res_entries(self, w: int, h: int, dpi: int) -> None:
        for entry, val in ((self.width_entry, w), (self.height_entry, h), (self.dpi_entry, dpi)):
            entry.delete(0, "end")
            entry.insert(0, str(val))

    def _sync_ui_to_config(self) -> None:
        self.cfg["ui_boost"] = bool(self.ui_boost_var.get())
        self.cfg["watchdog_enabled"] = bool(self.watchdog_var.get())
        self.cfg["auto_scrcpy"] = bool(self.auto_scrcpy_var.get())
        self.cfg["scrcpy_no_audio"] = bool(self.no_audio_var.get())
        self.cfg["show_boot_anim"] = bool(self.show_boot_anim_var.get())
        self.cfg["show_qemu_window"] = bool(self.show_qemu_var.get())
        self.cfg["cpu_max"] = bool(self.cpu_max_var.get())
        self.cfg["verbose_kmsg"] = bool(self.verbose_kmsg_var.get())
        self.cfg["selinux_permissive"] = bool(self.selinux_permissive_var.get())
        try:
            self.cfg["custom_width"] = max(320, int(self.width_entry.get().strip()))
            self.cfg["custom_height"] = max(480, int(self.height_entry.get().strip()))
            self.cfg["custom_dpi"] = max(120, int(self.dpi_entry.get().strip()))
        except ValueError:
            pass
        save_config(self.cfg)

    def _on_cpu_slider(self, value: float) -> None:
        cores = max(1, min(HOST_CPU_MAX, round(value)))
        self.cfg["cpu_cores"] = cores
        self.cpu_val_label.configure(text=f"{cores} nhân")
        save_config(self.cfg)

    def _on_ram_slider(self, value: float) -> None:
        ram = max(2048, min(16384, round(value / 512) * 512))
        self.cfg["ram_mb"] = ram
        self.ram_val_label.configure(text=f"{ram} MB")
        save_config(self.cfg)

    def _on_res_preset_change(self, choice: str) -> None:
        self.cfg["resolution_preset"] = choice
        dims = RESOLUTION_PRESETS.get(choice)
        if dims is not None:
            self._populate_res_entries(*dims)
            self.cfg["custom_width"], self.cfg["custom_height"], self.cfg["custom_dpi"] = dims
        save_config(self.cfg)

    def _on_root_mode_change(self, choice: str) -> None:
        self.cfg["root_mode"] = "ksu" if "KernelSU" in choice else "stock"
        save_config(self.cfg)
        self._log(f"Đã chuyển chế độ boot sang: {choice}")

    def _on_qemu_profile_change(self, choice: str) -> None:
        if "Ranchu" in choice:
            self.cfg["qemu_profile"] = "ranchu_no_audio"
        elif "Tối Giản" in choice:
            self.cfg["qemu_profile"] = "virt_minimal"
        else:
            self.cfg["qemu_profile"] = "virt_standard"
        save_config(self.cfg)
        self._log(f"Đã chuyển hồ sơ QEMU sang: {choice}")

    # --------------------------------------------------------------------------
    # Thread-Safe Logging & Status Queue
    # --------------------------------------------------------------------------
    def _log(self, msg: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.ui_queue.put(("log", f"[{stamp}] {msg}"))

    def _apk_log(self, msg: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.ui_queue.put(("apk_log", f"[{stamp}] {msg}"))

    def _set_state(self, state: str, label: str, color: str = "#94A3B8") -> None:
        self.vm_state = state
        self.ui_queue.put(("status", (label, color)))

    def _schedule_ui_pump(self) -> None:
        while True:
            try:
                kind, payload = self.ui_queue.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                self.console_box.insert("end", payload + "\n")
                self.console_box.see("end")
            elif kind == "apk_log":
                self.apk_log_box.insert("end", payload + "\n")
                self.apk_log_box.see("end")
            elif kind == "status":
                text, color = payload
                self.status_badge.configure(text=text, text_color=color)
            elif kind == "scrcpy_status":
                text, color = payload
                self.scrcpy_badge.configure(text=text, text_color=color)
            elif kind == "gsf":
                self.gsf_entry.delete(0, "end")
                self.gsf_entry.insert(0, payload)
            elif kind == "userdata_refresh":
                self.userdata_info_label.configure(text=self._describe_userdata())
            elif kind == "apk_progress":
                self.apk_progress.set(payload)
            elif kind == "btn_state":
                text, fg, hover = payload
                self.header_action_btn.configure(text=text, fg_color=fg, hover_color=hover)

        # Update boot timer smoothly while booting
        if self.boot_start_time is not None and self.vm_state in ("booting_kernel", "starting_services"):
            elapsed = time.monotonic() - self.boot_start_time
            mins, secs = divmod(elapsed, 60)
            self.boot_timer_label.configure(text=f"Boot Timer: {int(mins):02d}:{secs:04.1f}")

        self.after(150, self._schedule_ui_pump)

    # --------------------------------------------------------------------------
    # ADB Helpers (Non-Blocking Safe Wrappers)
    # --------------------------------------------------------------------------
    def _run_adb(self, args: list[str], timeout: int = 20, use_serial: bool = True) -> subprocess.CompletedProcess:
        if not ADB_EXE.is_file():
            raise FileNotFoundError(f"Không tìm thấy adb.exe tại {ADB_EXE}")
        cmd = [str(ADB_EXE)]
        if use_serial and args and args[0] not in ("start-server", "kill-server", "devices", "reconnect"):
            cmd.extend(["-s", self.active_adb_serial])
        cmd.extend(args)
        return subprocess.run(
            cmd,
            creationflags=CREATE_NO_WINDOW,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )

    def _detect_emulator_serial(self) -> tuple[str | None, bool]:
        """Returns (ready_serial, saw_offline_emulator)."""
        try:
            res = self._run_adb(["devices"], timeout=5, use_serial=False)
        except Exception:
            return None, False
        saw_offline = False
        fallback_ready = None
        for line in (res.stdout or "").splitlines():
            parts = line.strip().split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            if not serial.startswith("emulator-"):
                continue
            if state == "device":
                if serial == "emulator-5554":
                    return serial, False
                fallback_ready = serial
            elif state == "offline":
                saw_offline = True
        return fallback_ready, saw_offline

    def _ensure_avd_files(self, w: int, h: int, dpi: int) -> None:
        avd_subdir = AVD_DIR / "PixelOS17.avd"
        avd_subdir.mkdir(parents=True, exist_ok=True)
        (DATA_DIR / ".android").mkdir(parents=True, exist_ok=True)
        api_level = read_rom_api_level()

        # avdInfo_getDevicePath checks <avd_subdir>/encryptionkey.img (ignoring -encryption-key CLI)
        # to compute androidboot.boot_devices=<slot>.virtio_mmio for vbmeta/super.
        for asset_name in ("encryptionkey.img", "cache.img"):
            src_asset = ROM_DATA_DIR / asset_name
            dst_asset = avd_subdir / asset_name
            if src_asset.is_file() and (not dst_asset.is_file() or dst_asset.stat().st_size != src_asset.stat().st_size):
                try:
                    shutil.copy2(src_asset, dst_asset)
                except Exception:
                    pass

        has_cache_img = (avd_subdir / "cache.img").is_file()
        cache_ini_block = (
            "disk.cachePartition=yes\ndisk.cachePartition.size=64M\n"
            if has_cache_img
            else "disk.cachePartition=no\n"
        )

        with open(AVD_DIR / "PixelOS17.ini", "w", encoding="utf-8") as f:
            f.write(
                "avd.ini.encoding=UTF-8\n"
                f"path={avd_subdir}\n"
                "path.rel=PixelOS17.avd\n"
                f"target=android-{api_level}\n"
            )

        with open(avd_subdir / "config.ini", "w", encoding="utf-8") as f:
            f.write(
                "AvdId=PixelOS17\n"
                "abi.type=arm64-v8a\n"
                "avd.ini.displayname=PixelOS 17 Portable\n"
                "avd.ini.encoding=UTF-8\n"
                "image.sysdir.1=rom_data/\n"
                f"{cache_ini_block}"
                "disk.dataPartition.size=2048M\n"
                "fastboot.forceColdBoot=yes\n"
                "hw.accelerometer=yes\n"
                "hw.audioInput=yes\n"
                "hw.battery=yes\n"
                "hw.camera.back=emulated\n"
                "hw.camera.front=emulated\n"
                "hw.cpu.arch=arm64\n"
                f"hw.cpu.ncore={self.cfg['cpu_cores']}\n"
                "hw.dPad=no\n"
                "hw.device.name=pixel_7\n"
                "hw.gps=yes\n"
                "hw.gpu.enabled=yes\n"
                "hw.gpu.mode=swiftshader_indirect\n"
                "hw.initialOrientation=Portrait\n"
                "hw.keyboard=yes\n"
                f"hw.lcd.density={dpi}\n"
                f"hw.lcd.height={h}\n"
                f"hw.lcd.width={w}\n"
                "hw.mainKeys=no\n"
                f"hw.ramSize={self.cfg['ram_mb']}\n"
                "hw.sdCard=no\n"
                "hw.sensors.orientation=yes\n"
                "hw.sensors.proximity=yes\n"
                "runtime.network.latency=none\n"
                "runtime.network.speed=full\n"
                "showDeviceFrame=no\n"
                "skin.dynamic=yes\n"
                "vm.heapSize=512\n"
            )

    # --------------------------------------------------------------------------
    # VM Lifecycle (Launch, Boot Monitor, Post-Boot Mods, Watchdog, Clean Stop)
    # --------------------------------------------------------------------------
    def _toggle_vm(self) -> None:
        if self.vm_state == "idle" or self.vm_state == "error":
            self._start_vm_async()
        elif self.vm_state != "stopping":
            self._stop_vm_async()

    def _start_vm_async(self) -> None:
        self._sync_ui_to_config()

        missing = [
            p for p in (
                QEMU_AARCH64_EXE,
                ADB_EXE,
                ROM_DATA_DIR / "kernel-ranchu",
                ROM_DATA_DIR / "system.img",
                ROM_DATA_DIR / "vendor.img",
                ROM_DATA_DIR / "userdata.img",
            )
            if not p.is_file()
        ]
        if missing:
            messagebox.showerror(
                "Thiếu file thành phần",
                "Không tìm thấy các file bắt buộc:\n" + "\n".join(str(m) for m in missing),
            )
            return

        use_ksu = self.cfg.get("root_mode", "ksu") == "ksu"
        pending_expand = EXPAND_PENDING_FLAG.is_file()
        if pending_expand and not use_ksu:
            use_ksu = True
            self._log(
                "[STORAGE] Phát hiện yêu cầu mở rộng +10GB chờ xử lý: tạm chuyển 1 lần sang ramdisk_ksu.img để chạy resize2fs an toàn."
            )

        ramdisk_path = ROM_DATA_DIR / ("ramdisk_ksu.img" if use_ksu else "ramdisk_stock.img")
        if not ramdisk_path.is_file():
            fallback = ROM_DATA_DIR / "ramdisk.img"
            if fallback.is_file():
                ramdisk_path = fallback
            else:
                messagebox.showerror("Thiếu Ramdisk", f"Không tìm thấy {ramdisk_path}")
                return

        preset = self.cfg.get("resolution_preset", "Native / Default")
        dims = RESOLUTION_PRESETS.get(preset)
        if dims is not None:
            w, h, dpi = dims
        else:
            w = int(self.cfg.get("custom_width", 1080))
            h = int(self.cfg.get("custom_height", 2400))
            dpi = int(self.cfg.get("custom_dpi", 420))

        self._ensure_avd_files(w, h, dpi)

        self.stop_requested.clear()
        self.boot_start_time = time.monotonic()
        self.ui_queue.put(("btn_state", ("Dừng VM", "#DC2626", "#B91C1C")))
        self._set_state("booting_kernel", "TRẠNG THÁI: ĐANG BOOT KERNEL...", "#F59E0B")

        threading.Thread(
            target=self._vm_worker,
            args=(ramdisk_path, use_ksu, pending_expand, preset, w, h, dpi),
            daemon=True,
        ).start()

    def _vm_worker(
        self,
        ramdisk_path: Path,
        use_ksu: bool,
        pending_expand: bool,
        preset: str,
        w: int,
        h: int,
        dpi: int,
    ) -> None:
        try:
            env = os.environ.copy()
            env["ANDROID_SDK_ROOT"] = str(BASE_DIR)
            env["ANDROID_SDK_HOME"] = str(DATA_DIR)
            env["ANDROID_AVD_HOME"] = str(AVD_DIR)
            env["ANDROID_EMULATOR_HOME"] = str(DATA_DIR / ".android")
            env["ANDROID_EMULATOR_LAUNCHER_DIR"] = str(EMULATOR_DIR)
            env["ANDROID_EMU_ENABLE_CRASH_REPORTING"] = "0"

            qemu_dir = EMULATOR_DIR / "qemu" / "windows-x86_64"
            lib64_dir = EMULATOR_DIR / "lib64"
            qt_lib_dir = lib64_dir / "qt" / "lib"
            qt_plugins_dir = lib64_dir / "qt" / "plugins"
            swift_dir = lib64_dir / "gles_swiftshader"

            if qt_plugins_dir.is_dir():
                env["QT_QPA_PLATFORM_PLUGIN_PATH"] = str(qt_plugins_dir)
                env["QT_PLUGIN_PATH"] = str(qt_plugins_dir)
            env["QT_LOGGING_RULES"] = "default.warning=false"
            env["QT_OPENGL"] = "software"
            env["QMLSCENE_DEVICE"] = "softwarecontext"

            dll_search_dirs = [str(d) for d in (swift_dir, qt_lib_dir, lib64_dir, qemu_dir, EMULATOR_DIR) if d.is_dir()]
            if dll_search_dirs:
                env["PATH"] = os.pathsep.join(dll_search_dirs) + os.pathsep + env.get("PATH", "")

            if qemu_dir.is_dir() and swift_dir.is_dir():
                for dll_name in ("libEGL.dll", "libGLESv2.dll", "libGLES_CM.dll"):
                    src_dll = swift_dir / dll_name
                    if src_dll.is_file():
                        try:
                            shutil.copy2(src_dll, qemu_dir / dll_name)
                        except Exception:
                            pass

            qemu_running = (
                is_process_running_windows("qemu-system-aarch64.exe")
                or is_process_running_windows("qemu-system-aarch64-headless.exe")
            )
            if sys.platform == "win32" and not qemu_running:
                avd_run_dirs = {Path(tempfile.gettempdir()) / "avd" / "running"}
                local_appdata = os.environ.get("LOCALAPPDATA", "")
                if local_appdata:
                    avd_run_dirs.add(Path(local_appdata) / "Temp" / "avd" / "running")
                for run_dir in avd_run_dirs:
                    if run_dir.is_dir():
                        for stale in run_dir.iterdir():
                            try:
                                if stale.is_file() or stale.is_symlink():
                                    stale.unlink()
                            except Exception:
                                pass

            try:
                self._run_adb(["start-server"], timeout=10, use_serial=False)
            except Exception:
                pass

            api_level = read_rom_api_level()
            avd_subdir = AVD_DIR / "PixelOS17.avd"
            enc_key_path = avd_subdir / "encryptionkey.img"
            if not enc_key_path.is_file():
                enc_key_path = ROM_DATA_DIR / "encryptionkey.img"
            cache_img_path = avd_subdir / "cache.img"
            qemu_profile = self.cfg.get("qemu_profile", "virt_minimal")
            show_boot_anim = bool(self.cfg.get("show_boot_anim", False))
            show_qemu_window = bool(self.cfg.get("show_qemu_window", False))
            cpu_max = bool(self.cfg.get("cpu_max", True))
            verbose_kmsg = bool(self.cfg.get("verbose_kmsg", True))
            selinux_permissive = bool(self.cfg.get("selinux_permissive", True))

            qemu_bin = (
                QEMU_AARCH64_HEADLESS_EXE
                if (not show_qemu_window and QEMU_AARCH64_HEADLESS_EXE.is_file())
                else QEMU_AARCH64_EXE
            )

            if qemu_profile == "ranchu_no_audio":
                machine_type = "ranchu"
                feature_flags = (
                    "-WindowsHypervisorPlatform,-Vulkan,-VirtioSndCard,-VirtconsoleLogcat,"
                    "-VirtioWifi,-VirtioVsockPipe,-VirtioInput,-VirtioGpuNativeSync,"
                    "-VirtioMouse,-VirtioTablet,-VirtioDualModeMouse"
                )
                no_audio_flag = True
            elif qemu_profile == "virt_standard":
                machine_type = "virt"
                feature_flags = "-WindowsHypervisorPlatform,-Vulkan"
                no_audio_flag = False
            else:
                machine_type = "virt"
                feature_flags = "-WindowsHypervisorPlatform,-Vulkan,-VirtioVsockPipe,-VirtioInput"
                no_audio_flag = False

            dns_server = str(self.cfg.get("dns_server", "8.8.8.8,1.1.1.1")).strip() or "8.8.8.8,1.1.1.1"
            cmd = [
                str(qemu_bin),
                "-avd", "PixelOS17",
                "-sysdir", str(ROM_DATA_DIR),
                "-kernel", str(ROM_DATA_DIR / "kernel-ranchu"),
                "-ramdisk", str(ramdisk_path),
                "-system", str(ROM_DATA_DIR / "system.img"),
                "-vendor", str(ROM_DATA_DIR / "vendor.img"),
            ]
            if enc_key_path.is_file():
                cmd.extend(["-encryption-key", str(enc_key_path)])
            cmd.extend(["-data", str(ROM_DATA_DIR / "userdata.img")])
            if cache_img_path.is_file():
                cmd.extend(["-cache", str(cache_img_path)])
            else:
                cmd.append("-no-cache")
            cmd.extend([
                "-cores", str(self.cfg["cpu_cores"]),
                "-memory", str(self.cfg["ram_mb"]),
                "-gpu", "swiftshader_indirect",
                "-accel", "off",
                "-feature", feature_flags,
                "-dns-server", dns_server,
                "-no-snapshot",
                "-no-snapshot-save",
                "-no-snapshot-load",
                "-show-kernel",
            ])
            if verbose_kmsg:
                cmd.append("-verbose")
            if selinux_permissive:
                cmd.extend(["-selinux", "permissive"])
            if no_audio_flag:
                cmd.append("-no-audio")
            if not show_boot_anim:
                cmd.append("-no-boot-anim")
            if not show_qemu_window:
                cmd.append("-no-window")
            if preset != "Native / Default":
                cmd.extend(["-skin", f"{w}x{h}"])
            cmd.extend(["-qemu", "-machine", f"type={machine_type}"])
            if cpu_max:
                cmd.extend(["-cpu", "max"])
            cmd.extend(["-accel", "tcg,thread=multi", "-no-reboot"])

            self._log(
                f"Khởi chạy {qemu_bin.name} (API {api_level}, {self.cfg['cpu_cores']} nhân, {self.cfg['ram_mb']} MB, "
                f"ramdisk={ramdisk_path.name}, machine={machine_type}, cpu={'max' if cpu_max else 'default'}, "
                f"profile={qemu_profile}, selinux={'permissive' if selinux_permissive else 'enforcing'}, "
                f"verbose={'ON' if verbose_kmsg else 'OFF'}, bootanim={'ON' if show_boot_anim else 'OFF'})"
            )
            boot_log_path = DATA_DIR / "last_emulator_boot.log"
            recent_lines: deque[str] = deque(maxlen=120)
            last_milestone = {"line": ""}
            fatal_err = {"msg": ""}
            fatal_event = threading.Event()

            self.emulator_proc = subprocess.Popen(
                cmd,
                cwd=str(EMULATOR_DIR),
                env=env,
                creationflags=CREATE_NO_WINDOW,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                bufsize=1,
            )
            self.job_guard.assign(self.emulator_proc)

            def _drain_emu_output(proc: subprocess.Popen) -> None:
                keywords = (
                    "fatal", "panic", "error", "warning |", "linux version",
                    "first_stage", "first stage", "second stage", "init:",
                    "kernel command line", "freeing unused", "ueventd",
                    "selinux", "secilc", "apexd", "bootanim", "adbd", "mounted",
                    "androidboot", "bootconfig", "zygote", "el0_da", "el0_undef",
                    "failed to read vbmeta", "realpath failed", "unable to open selinux policy",
                )
                verbose_stream_markers = (
                    "init:", "first stage", "first_stage", "second stage",
                    "kernel command line", "freeing unused", "ueventd",
                    "selinux", "secilc", "apexd", "bootanim", "adbd", "zygote",
                    "androidboot", "bootconfig", "failed to read vbmeta",
                    "realpath failed", "unable to open selinux policy",
                    "el0_da", "el0_undef", "attempted to kill init",
                )
                fatal_patterns = (
                    "pci bus not available",
                    "unsupported machine type",
                    "invalid machine type",
                    "kernel panic - not syncing",
                    "fatal |",
                )
                panic_trigger_patterns = (
                    "internal error:",
                    "unable to handle kernel",
                    "oops - cfi",
                    "kernel panic",
                    "attempted to kill init",
                    "el0_da",
                    "el0_undef",
                )
                panic_capture_left = 0
                panic_summary = ""
                try:
                    with open(boot_log_path, "w", encoding="utf-8", errors="replace") as lf:
                        if proc.stdout is None:
                            return
                        for raw_line in proc.stdout:
                            line = raw_line.rstrip("\r\n")
                            lf.write(line + "\n")
                            lf.flush()
                            if not line.strip():
                                continue
                            recent_lines.append(line)
                            low = line.lower()
                            if any(p in low for p in panic_trigger_patterns):
                                self._log(f"[QEMU] {line[:180]}")
                                if not panic_summary or "kernel panic" in low or "attempted to kill init" in low:
                                    panic_summary = line[:220]
                                if panic_capture_left == 0:
                                    panic_capture_left = 40
                            elif panic_capture_left > 0:
                                panic_capture_left -= 1
                                self._log(f"[QEMU] {line[:180]}")
                                if panic_capture_left == 0 and not fatal_event.is_set():
                                    fatal_err["msg"] = fatal_err["msg"] or panic_summary or line[:220]
                                    fatal_event.set()
                            if any(p in low for p in fatal_patterns) and not fatal_event.is_set():
                                if not fatal_err["msg"] or "kernel panic" in low:
                                    fatal_err["msg"] = line[:220]
                                if "kernel panic" not in low:
                                    fatal_event.set()
                            if any(k in low for k in keywords):
                                last_milestone["line"] = line[:140]
                                should_stream = any(
                                    k in low
                                    for k in ("fatal", "panic", "error", "first_stage", "adbd", "failed to read vbmeta", "realpath failed")
                                )
                                if verbose_kmsg and any(m in low for m in verbose_stream_markers):
                                    should_stream = True
                                if (
                                    should_stream
                                    and panic_capture_left == 0
                                    and not any(p in low for p in panic_trigger_patterns)
                                ):
                                    self._log(f"[QEMU] {line[:180]}")
                            if "kernel panic - not syncing" in low and not fatal_event.is_set():
                                def _delayed_fatal(msg: str = line[:220]) -> None:
                                    time.sleep(0.8)
                                    if not fatal_event.is_set():
                                        fatal_err["msg"] = fatal_err["msg"] or msg
                                        fatal_event.set()
                                threading.Thread(target=_delayed_fatal, daemon=True).start()
                except Exception:
                    pass

            threading.Thread(target=_drain_emu_output, args=(self.emulator_proc,), daemon=True).start()

            # Wait up to 360s for ADB device (ARM64 TCG cold boot on i5-3475S takes ~2-4 mins)
            adb_ready = False
            for tick in range(360):
                if self.stop_requested.is_set():
                    return
                if fatal_event.is_set():
                    time.sleep(0.4)
                    tail = " | ".join(list(recent_lines)[-20:])
                    tail_low = (fatal_err["msg"] + " " + tail).lower()
                    hint = ""
                    if "secilc" in tail_low or "unable to open selinux policy" in tail_low:
                        hint = (
                            " | Gợi ý: /system/bin/secilc trên GSI lỗi SIGSEGV khi tự compile SEPolicy. "
                            "Hãy rebuild bản portable mới nhất (CI đã precompile sẵn precompiled_sepolicy + đồng bộ .sha256)."
                        )
                    elif "vbmeta" in tail_low or "/dev/block/by-name/super" in tail_low:
                        hint = (
                            " | Gợi ý: init không thấy phân vùng vbmeta/super do lệch slot virtio_mmio "
                            "(androidboot.boot_devices). Kiểm tra avd/PixelOS17.avd/encryptionkey.img "
                            "và dùng hồ sơ 'Virt Tối Giản'."
                        )
                    elif "attempted to kill init" in tail_low or "el0_da" in tail_low or "el0_undef" in tail_low:
                        hint = (
                            " | Gợi ý: init userspace crash (EL0). Hãy bật '-cpu max', chọn hồ sơ "
                            "'Virt Tối Giản', giữ SELinux Permissive, thử 'Boot Thường (Stock)', "
                            "và dùng bản build API 37.0 (GKI 6.12) khớp ABI Android 17 của GSI."
                        )
                    elif use_ksu and ("panic" in tail_low or "cfi" in tail_low):
                        hint = " | Gợi ý: thử chuyển sang 'Boot Thường (Stock / No-KSU)', chọn 'Virt Tối Giản', hoặc rebuild với GKI khớp API GSI."
                    raise RuntimeError(f"QEMU lỗi khởi động: {fatal_err['msg']}{hint}")
                if self.emulator_proc.poll() is not None:
                    tail = " | ".join(list(recent_lines)[-8:])
                    raise RuntimeError(f"Emulator thoát sớm (code={self.emulator_proc.returncode}): {tail[-400:]}")
                serial, saw_offline = self._detect_emulator_serial()
                if serial:
                    self.active_adb_serial = serial
                    adb_ready = True
                    break
                if tick > 0 and tick % 20 == 0:
                    if saw_offline:
                        try:
                            self._run_adb(["reconnect", "offline"], timeout=5, use_serial=False)
                        except Exception:
                            pass
                    hint = f" | {last_milestone['line']}" if last_milestone["line"] else ""
                    self._log(f"[BOOT] Đang chờ ADB ({tick}s/360s)...{hint}")
                time.sleep(1.0)

            if not adb_ready:
                tail = " | ".join(list(recent_lines)[-6:])
                raise RuntimeError(
                    f"Hết thời gian chờ ADB nhận diện thiết bị ảo (360s). Xem {boot_log_path}. Log cuối: {tail[-320:]}"
                )

            self._set_state("starting_services", "TRẠNG THÁI: ĐANG KHỞI ĐỘNG ANDROID SERVICES...", "#38BDF8")
            self._log(f"ADB đã kết nối ({self.active_adb_serial}). Đang chờ sys.boot_completed=1...")

            booted = False
            for tick in range(320):
                if self.stop_requested.is_set() or (self.emulator_proc and self.emulator_proc.poll() is not None):
                    return
                res = self._run_adb(["shell", "getprop", "sys.boot_completed"], timeout=6)
                if res.returncode == 0 and res.stdout.strip() == "1":
                    booted = True
                    break
                if tick > 0 and tick % 20 == 0:
                    self._log(f"[BOOT] Đang khởi động Android ART/SystemServer ({int(tick * 1.5)}s)...")
                time.sleep(1.5)

            if not booted:
                raise RuntimeError("Android không hoàn tất boot trong thời gian quy định (480s).")

            elapsed = time.monotonic() - (self.boot_start_time or time.monotonic())
            self._log(f"Boot hoàn tất sau {elapsed:.1f} giây!")
            self._set_state("ready", f"TRẠNG THÁI: SẴN SÀNG ({elapsed:.1f}s)", "#22C55E")

            # Execute Post-Boot Automations
            if pending_expand:
                self._perform_online_userdata_resize()

            if use_ksu and KSU_APK.is_file():
                pm_check = self._run_adb(["shell", "pm", "path", "me.weishu.kernelsu"], timeout=10)
                if "package:" not in pm_check.stdout:
                    self._log("Đang cài đặt KernelSU Manager (tools/apk/KernelSU.apk)...")
                    inst = self._run_adb(["install", "-r", "-d", str(KSU_APK)], timeout=60)
                    self._log("Cài KernelSU.apk: " + ("Thành công" if inst.returncode == 0 else inst.stderr.strip()))

            if preset != "Native / Default":
                self._run_adb(["shell", "wm", "size", f"{w}x{h}"], timeout=10)
                self._run_adb(["shell", "wm", "density", str(dpi)], timeout=10)
                self._log(f"Đã áp dụng độ phân giải {w}x{h} @ {dpi} DPI.")

            if self.cfg.get("ui_boost", True):
                self._apply_ui_boost()

            if self.cfg.get("auto_scrcpy", True):
                self._launch_scrcpy_worker()

        except Exception as exc:
            if self.emulator_proc and self.emulator_proc.poll() is None:
                kill_process_tree(self.emulator_proc.pid)
                self.emulator_proc = None
            self._log(f"[LỖI VM] {exc}")
            self._set_state("error", "TRẠNG THÁI: LỖI KHỞI CHẠY", "#EF4444")
            self.ui_queue.put(("btn_state", ("Khởi Chạy VM", "#2563EB", "#1D4ED8")))

    def _apply_ui_boost(self) -> None:
        cmds = [
            ["shell", "settings", "put", "global", "window_animation_scale", "0.25"],
            ["shell", "settings", "put", "global", "transition_animation_scale", "0.25"],
            ["shell", "settings", "put", "global", "animator_duration_scale", "0.25"],
            ["shell", "settings", "put", "global", "disable_window_blurs", "1"],
            ["shell", "cmd", "power", "set-fixed-performance-mode-enabled", "true"],
            ["shell", "am", "kill-all"],
        ]
        for c in cmds:
            try:
                self._run_adb(c, timeout=8)
            except Exception:
                pass
        self._log("[UI BOOST] Đã bật tối ưu cân bằng: anim 0.25x, tắt blur, fixed performance mode.")

    def _perform_online_userdata_resize(self) -> None:
        try:
            self._log("[STORAGE] Đang tìm block device của /data để chạy resize2fs...")
            df_res = self._run_adb(["shell", "df", "-P", "/data"], timeout=10)
            lines = [ln.strip() for ln in df_res.stdout.splitlines() if ln.strip()]
            dev_path = None
            for ln in lines[1:]:
                parts = ln.split()
                if parts and parts[0].startswith("/dev/"):
                    dev_path = parts[0]
                    break
            if not dev_path:
                raise RuntimeError(f"Không xác định được block device từ df /data: {df_res.stdout}")

            res = self._run_adb(["shell", "su", "-c", f"resize2fs {dev_path}"], timeout=90)
            if res.returncode == 0:
                if EXPAND_PENDING_FLAG.is_file():
                    EXPAND_PENDING_FLAG.unlink()
                self._log(f"[STORAGE] resize2fs {dev_path} thành công! Đã nhận đủ +10GB bảo toàn dữ liệu.")
                self.ui_queue.put(("userdata_refresh", None))
            else:
                self._log(f"[STORAGE] resize2fs thất bại (cần cấp quyền su cho shell hoặc kiểm tra root): {res.stderr.strip()}")
        except Exception as exc:
            self._log(f"[STORAGE] Lỗi mở rộng phân vùng /data: {exc}")

    def _update_scrcpy_audio_btn(self) -> None:
        if not hasattr(self, "btn_scrcpy_audio"):
            return
        muted = bool(self.cfg.get("scrcpy_no_audio", True))
        if muted:
            self.btn_scrcpy_audio.configure(
                text="Âm thanh Scrcpy: TẮT",
                fg_color="#475569",
                hover_color="#334155",
            )
        else:
            self.btn_scrcpy_audio.configure(
                text="Âm thanh Scrcpy: BẬT",
                fg_color="#059669",
                hover_color="#047857",
            )

    def _on_scrcpy_audio_switch(self) -> None:
        self._sync_ui_to_config()
        self._update_scrcpy_audio_btn()
        state_lbl = "TẮT (--no-audio)" if self.cfg.get("scrcpy_no_audio", True) else "BẬT"
        self._log(f"[SCRCPY] Đã chuyển âm thanh Scrcpy sang: {state_lbl}.")
        if self.scrcpy_proc and self.scrcpy_proc.poll() is None and self.vm_state == "ready":
            threading.Thread(target=self._restart_scrcpy_worker, daemon=True).start()

    def _toggle_scrcpy_audio_async(self) -> None:
        new_no_audio = not bool(self.cfg.get("scrcpy_no_audio", True))
        self.cfg["scrcpy_no_audio"] = new_no_audio
        self.no_audio_var.set(new_no_audio)
        save_config(self.cfg)
        self._update_scrcpy_audio_btn()
        state_lbl = "TẮT (--no-audio)" if new_no_audio else "BẬT (truyền qua Scrcpy)"
        self._log(f"[SCRCPY] Âm thanh Scrcpy -> {state_lbl}.")
        if self.scrcpy_proc and self.scrcpy_proc.poll() is None and self.vm_state == "ready":
            threading.Thread(target=self._restart_scrcpy_worker, daemon=True).start()

    def _restart_scrcpy_worker(self) -> None:
        proc = self.scrcpy_proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                kill_process_tree(proc.pid)
        self.scrcpy_proc = None
        self._launch_scrcpy_worker()

    def _launch_scrcpy_async(self) -> None:
        threading.Thread(target=self._launch_scrcpy_worker, daemon=True).start()

    def _launch_scrcpy_worker(self) -> None:
        if not SCRCPY_EXE.is_file():
            self._log(f"[SCRCPY] Không tìm thấy {SCRCPY_EXE}. Hãy chạy workflow build-launcher hoặc chép tools/scrcpy/.")
            return
        if self.scrcpy_proc and self.scrcpy_proc.poll() is None:
            self._log("[SCRCPY] Cửa sổ Scrcpy đang chạy sẵn.")
            return

        env = os.environ.copy()
        env["ADB"] = str(ADB_EXE)
        cmd = [
            str(SCRCPY_EXE),
            f"--serial={self.active_adb_serial}",
            "--video-codec=h264",
            f"--max-fps={self.cfg.get('scrcpy_max_fps', 60)}",
            f"--video-bit-rate={self.cfg.get('scrcpy_bitrate', '8M')}",
            "--render-driver=direct3d",
            "--window-title=PixelOS 17 Portable (DX11)",
        ]
        no_audio = bool(self.cfg.get("scrcpy_no_audio", True))
        if no_audio:
            cmd.append("--no-audio")

        try:
            self.scrcpy_proc = subprocess.Popen(
                cmd,
                cwd=str(SCRCPY_EXE.parent),
                env=env,
                creationflags=CREATE_NO_WINDOW,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.job_guard.assign(self.scrcpy_proc)
            audio_tag = "Audio: OFF" if no_audio else "Audio: ON"
            self.ui_queue.put(("scrcpy_status", (f"Scrcpy: Đang kết nối (DX11 · {audio_tag})", "#22C55E")))
            self._log(f"Đã mở Scrcpy tối ưu cho Intel HD 2500 (--render-driver=direct3d --video-codec=h264, {audio_tag}).")
        except Exception as exc:
            self._log(f"[SCRCPY] Lỗi khởi chạy: {exc}")

    def _stop_vm_async(self) -> None:
        self.stop_requested.set()
        self._set_state("stopping", "TRẠNG THÁI: ĐANG DỪNG MÁY ẢO...", "#F59E0B")
        threading.Thread(target=self._stop_vm_worker, daemon=True).start()

    def _stop_vm_worker(self) -> None:
        for proc in (self.record_proc, self.scrcpy_proc):
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    kill_process_tree(proc.pid)

        self.is_recording = False
        self.scrcpy_proc = None
        self.record_proc = None

        try:
            if ADB_EXE.is_file():
                self._run_adb(["emu", "kill"], timeout=6)
        except Exception:
            pass

        if self.emulator_proc:
            try:
                self.emulator_proc.wait(timeout=6)
            except Exception:
                kill_process_tree(self.emulator_proc.pid)
        self.emulator_proc = None

        if sys.platform == "win32":
            for exe_name in ("qemu-system-aarch64.exe", "qemu-system-aarch64-headless.exe"):
                if is_process_running_windows(exe_name):
                    subprocess.run(
                        ["taskkill", "/F", "/IM", exe_name],
                        creationflags=CREATE_NO_WINDOW,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )

        self.boot_start_time = None
        self.ui_queue.put(("scrcpy_status", ("Scrcpy: Chưa kết nối", "#94A3B8")))
        self.ui_queue.put(("btn_state", ("Khởi Chạy VM", "#2563EB", "#1D4ED8")))
        self._set_state("idle", "TRẠNG THÁI: SẴN SÀNG (IDLE)", "#94A3B8")
        self._log("Đã tắt máy ảo sạch sẽ (không còn tiến trình mồ côi).")

    def _start_watchdog_thread(self) -> None:
        def watch() -> None:
            while True:
                time.sleep(1.5)
                if not self.cfg.get("watchdog_enabled", True):
                    continue
                if self.vm_state in ("booting_kernel", "starting_services", "ready"):
                    if self.emulator_proc and self.emulator_proc.poll() is not None and not self.stop_requested.is_set():
                        self._log(f"[WATCHDOG] Cảnh báo: Emulator đã dừng đột ngột (code={self.emulator_proc.returncode}).")
                        self.boot_start_time = None
                        self.ui_queue.put(("btn_state", ("Khởi Chạy VM", "#2563EB", "#1D4ED8")))
                        self._set_state("error", "TRẠNG THÁI: CRASH DETECTED", "#EF4444")
                        self.ui_queue.put(("scrcpy_status", ("Scrcpy: Ngắt kết nối", "#EF4444")))
                if self.vm_state == "ready":
                    if self.scrcpy_proc and self.scrcpy_proc.poll() is not None:
                        self.ui_queue.put(("scrcpy_status", ("Scrcpy: Đã đóng cửa sổ", "#F59E0B")))
                        self.scrcpy_proc = None

        threading.Thread(target=watch, daemon=True).start()

    # --------------------------------------------------------------------------
    # Resolution, Screenshot & Screen Recording
    # --------------------------------------------------------------------------
    def _apply_resolution_live(self) -> None:
        try:
            w = max(320, int(self.width_entry.get().strip()))
            h = max(480, int(self.height_entry.get().strip()))
            dpi = max(120, int(self.dpi_entry.get().strip()))
        except ValueError:
            messagebox.showwarning("Sai định dạng", "Width, Height và DPI phải là số nguyên hợp lệ.")
            return

        self.cfg["resolution_preset"] = "Custom"
        self.cfg["custom_width"], self.cfg["custom_height"], self.cfg["custom_dpi"] = w, h, dpi
        self.res_menu.set("Custom")
        save_config(self.cfg)

        if self.vm_state == "ready":
            def run_apply() -> None:
                self._run_adb(["shell", "wm", "size", f"{w}x{h}"], timeout=10)
                self._run_adb(["shell", "wm", "density", str(dpi)], timeout=10)
                self._log(f"Đã cập nhật trực tiếp qua ADB: {w}x{h} @ {dpi} DPI.")

            threading.Thread(target=run_apply, daemon=True).start()
        else:
            self._log(f"Đã lưu cấu hình độ phân giải {w}x{h} @ {dpi} DPI cho lần boot tới.")

    def _reset_resolution_default(self) -> None:
        self.cfg["resolution_preset"] = "Native / Default"
        self.cfg["custom_width"], self.cfg["custom_height"], self.cfg["custom_dpi"] = 1080, 2400, 420
        self.res_menu.set("Native / Default")
        self._populate_res_entries(1080, 2400, 420)
        save_config(self.cfg)

        if self.vm_state == "ready":
            def run_reset() -> None:
                self._run_adb(["shell", "wm", "size", "reset"], timeout=10)
                self._run_adb(["shell", "wm", "density", "reset"], timeout=10)
                self._log("Đã reset độ phân giải & DPI về mặc định gốc của ROM.")

            threading.Thread(target=run_reset, daemon=True).start()
        else:
            self._log("Đã reset độ phân giải về Native / Default.")

    def _take_screenshot_async(self) -> None:
        def worker() -> None:
            try:
                SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
                out_file = SCREENSHOT_DIR / f"pixelos_{time.strftime('%Y%m%d_%H%M%S')}.png"
                res = subprocess.run(
                    [str(ADB_EXE), "-s", self.active_adb_serial, "exec-out", "screencap", "-p"],
                    creationflags=CREATE_NO_WINDOW,
                    capture_output=True,
                    timeout=15,
                )
                if res.returncode == 0 and res.stdout.startswith(b"\x89PNG"):
                    out_file.write_bytes(res.stdout)
                    self._log(f"Đã lưu ảnh chụp màn hình: {out_file}")
                else:
                    self._log("Không thể chụp ảnh màn hình (kiểm tra máy ảo đã boot chưa).")
            except Exception as exc:
                self._log(f"Lỗi chụp ảnh: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    def _toggle_recording_async(self) -> None:
        if not self.is_recording:
            if not SCRCPY_EXE.is_file():
                self._log("Thiếu tools/scrcpy/scrcpy.exe để quay video.")
                return
            RECORDING_DIR.mkdir(parents=True, exist_ok=True)
            out_mp4 = RECORDING_DIR / f"rec_{time.strftime('%Y%m%d_%H%M%S')}.mp4"
            env = os.environ.copy()
            env["ADB"] = str(ADB_EXE)
            try:
                self.record_proc = subprocess.Popen(
                    [
                        str(SCRCPY_EXE),
                        f"--serial={self.active_adb_serial}",
                        "--no-playback",
                        "--no-audio",
                        "--video-codec=h264",
                        f"--record={out_mp4}",
                    ],
                    cwd=str(SCRCPY_EXE.parent),
                    env=env,
                    creationflags=CREATE_NO_WINDOW,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                self.job_guard.assign(self.record_proc)
                self.is_recording = True
                self.btn_record.configure(text="Dừng Quay Video", fg_color="#DC2626", hover_color="#B91C1C")
                self._log(f"Đang quay video màn hình -> {out_mp4}")
            except Exception as exc:
                self._log(f"Lỗi quay video: {exc}")
        else:
            if self.record_proc and self.record_proc.poll() is None:
                self.record_proc.terminate()
            self.record_proc = None
            self.is_recording = False
            self.btn_record.configure(text="Quay Video (MP4)", fg_color="#475569", hover_color="#334155")
            self._log("Đã dừng quay video và đóng gói file MP4.")

    # --------------------------------------------------------------------------
    # Tab 2: Drag-and-Drop APK / APKS / XAPK Installer
    # --------------------------------------------------------------------------
    def _on_windnd_drop(self, raw_files: list[bytes]) -> None:
        paths: list[str] = []
        for item in raw_files:
            try:
                decoded = item.decode("utf-8")
            except UnicodeDecodeError:
                decoded = item.decode("mbcs", errors="replace")
            if Path(decoded).suffix.lower() in (".apk", ".apks", ".xapk"):
                paths.append(decoded)
        if paths:
            self.tabview.set("2. Cài Đặt APK (Kéo Thả)")
            self._enqueue_apks(paths)
        else:
            self._apk_log("Bỏ qua file không phải .apk / .apks / .xapk.")

    def _browse_apks(self) -> None:
        files = filedialog.askopenfilenames(
            title="Chọn file APK / APKS / XAPK",
            filetypes=[("Android Packages", "*.apk *.apks *.xapk"), ("All Files", "*.*")],
        )
        if files:
            self._enqueue_apks(list(files))

    def _clear_done_apks(self) -> None:
        self.apk_log_box.delete("1.0", "end")
        self.apk_progress.set(0)

    def _enqueue_apks(self, paths: list[str]) -> None:
        for p in paths:
            self.apk_queue_items.append({"path": p})
            self._apk_log(f"[HÀNG ĐỢI] {Path(p).name}")
        if not self.apk_installing:
            self.apk_installing = True
            threading.Thread(target=self._process_apk_queue, daemon=True).start()

    def _process_apk_queue(self) -> None:
        total = len(self.apk_queue_items)
        done = 0
        try:
            while self.apk_queue_items:
                item = self.apk_queue_items.pop(0)
                pkg_path = Path(item["path"])
                ext = pkg_path.suffix.lower()
                self._apk_log(f"Đang cài đặt: {pkg_path.name}...")

                try:
                    if ext == ".apk":
                        res = self._run_adb(["install", "-r", "-d", str(pkg_path)], timeout=180)
                    else:
                        # Extract split APKs from .apks or .xapk and run install-multiple
                        with tempfile.TemporaryDirectory(prefix="apk_bundle_") as tmpdir:
                            with zipfile.ZipFile(pkg_path, "r") as zf:
                                apk_entries = [
                                    m for m in zf.namelist()
                                    if m.lower().endswith(".apk") and not m.startswith("__MACOSX")
                                ]
                                if not apk_entries:
                                    raise RuntimeError("Không tìm thấy file .apk bên trong gói nén.")
                                extracted = []
                                for entry in apk_entries:
                                    out = Path(tmpdir) / Path(entry).name
                                    with zf.open(entry) as src, open(out, "wb") as dst:
                                        shutil.copyfileobj(src, dst)
                                    extracted.append(str(out))
                            res = self._run_adb(["install-multiple", "-r", "-d", *extracted], timeout=240)

                    if res.returncode == 0:
                        self._apk_log(f"[SUCCESS] {pkg_path.name} -> Đã cài thành công.")
                    else:
                        err = (res.stderr or res.stdout).strip()
                        self._apk_log(f"[FAILED] {pkg_path.name} -> {err}")
                except Exception as exc:
                    self._apk_log(f"[ERROR] {pkg_path.name} -> {exc}")

                done += 1
                total_now = max(total, done + len(self.apk_queue_items))
                self.ui_queue.put(("apk_progress", done / max(1, total_now)))
        finally:
            self.apk_installing = False

    # --------------------------------------------------------------------------
    # Tab 3: GSF ID, +10GB Sparse Userdata, and Dev Bonus Tweaks
    # --------------------------------------------------------------------------
    def _fetch_gsf_id_async(self) -> None:
        def worker() -> None:
            try:
                res = self._run_adb(
                    [
                        "shell",
                        "content",
                        "query",
                        "--uri",
                        "content://com.google.android.gsf.gservices",
                        "--projection",
                        "value",
                        "--where",
                        "name='android_id'",
                    ],
                    timeout=12,
                )
                m = re.search(r"value=(\d+)", res.stdout or "")
                if m:
                    gsf_id = m.group(1)
                    self.ui_queue.put(("gsf", gsf_id))
                    self._log(f"[GSF ID] Lấy thành công qua content query: {gsf_id}")
                    return

                # Fallback: stream gservices.db via root su and query with Python's built-in sqlite3
                db_res = subprocess.run(
                    [
                        str(ADB_EXE),
                        "-s",
                        self.active_adb_serial,
                        "exec-out",
                        "su",
                        "-c",
                        "cat /data/data/com.google.android.gsf/databases/gservices.db",
                    ],
                    creationflags=CREATE_NO_WINDOW,
                    capture_output=True,
                    timeout=15,
                )
                if db_res.returncode == 0 and db_res.stdout.startswith(b"SQLite format 3"):
                    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
                        tf.write(db_res.stdout)
                        tmp_db = tf.name
                    try:
                        conn = sqlite3.connect(tmp_db)
                        row = conn.execute("SELECT value FROM main WHERE name='android_id'").fetchone()
                        conn.close()
                        if row and row[0]:
                            self.ui_queue.put(("gsf", str(row[0])))
                            self._log(f"[GSF ID] Lấy thành công từ gservices.db: {row[0]}")
                            return
                    finally:
                        os.remove(tmp_db)

                self._log("[GSF ID] Chưa có android_id (hãy mở Play Store/GSF hoặc kiểm tra quyền root).")
            except Exception as exc:
                self._log(f"[GSF ID] Lỗi truy vấn: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    def _copy_gsf_id(self) -> None:
        val = self.gsf_entry.get().strip()
        if not val:
            return
        self.clipboard_clear()
        self.clipboard_append(val)
        self._log(f"Đã copy GSF ID ({val}) vào Clipboard.")

    def _describe_userdata(self) -> str:
        ud = ROM_DATA_DIR / "userdata.img"
        if not ud.is_file():
            return "rom_data/userdata.img: Chưa tìm thấy"
        gb = ud.stat().st_size / (1024 ** 3)
        pending = " (Đang chờ resize2fs)" if EXPAND_PENDING_FLAG.is_file() else ""
        return f"Dung lượng ảo hiện tại: {gb:.2f} GB{pending}"

    def _expand_userdata_10gb(self) -> None:
        if (
            self.vm_state != "idle"
            or is_process_running_windows("qemu-system-aarch64.exe")
            or is_process_running_windows("qemu-system-aarch64-headless.exe")
        ):
            messagebox.showwarning(
                "Máy ảo đang chạy",
                "Vui lòng tắt hoàn toàn máy ảo trước khi mở rộng userdata.img!",
            )
            return

        ud = ROM_DATA_DIR / "userdata.img"
        if not ud.is_file():
            messagebox.showerror("Thiếu file", f"Không tìm thấy {ud}")
            return

        try:
            new_bytes = set_ntfs_sparse_and_extend(ud, 10 * (1024 ** 3))
            EXPAND_PENDING_FLAG.write_text(str(new_bytes), encoding="utf-8")
            self.userdata_info_label.configure(text=self._describe_userdata())
            self._log(
                f"[STORAGE] Đã nới rộng userdata.img dạng sparse lên {new_bytes / (1024**3):.2f} GB. Sẽ tự resize2fs ở lần boot kế tiếp!"
            )
            messagebox.showinfo(
                "Mở rộng thành công",
                f"userdata.img đã tăng thêm +10GB (tổng {new_bytes / (1024**3):.2f} GB).\n"
                "Lần boot tiếp theo, hệ thống sẽ tự chạy resize2fs bảo toàn dữ liệu.",
            )
        except Exception as exc:
            messagebox.showerror("Lỗi mở rộng bộ nhớ", str(exc))

    def _open_adb_shell_console(self) -> None:
        if not ADB_EXE.is_file():
            messagebox.showerror("Thiếu ADB", f"Không tìm thấy {ADB_EXE}")
            return
        try:
            subprocess.Popen(
                ["cmd.exe", "/k", str(ADB_EXE), "-s", self.active_adb_serial, "shell"],
                creationflags=CREATE_NEW_CONSOLE,
            )
        except Exception as exc:
            self._log(f"Lỗi mở ADB Shell: {exc}")

    def _push_file_to_download_async(self) -> None:
        files = filedialog.askopenfilenames(title="Chọn file gửi vào /sdcard/Download")
        if not files:
            return

        def worker() -> None:
            for fpath in files:
                p = Path(fpath)
                dest = f"/sdcard/Download/{p.name}"
                res = self._run_adb(["push", str(p), dest], timeout=180)
                if res.returncode == 0:
                    self._run_adb(
                        [
                            "shell",
                            "am",
                            "broadcast",
                            "-a",
                            "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
                            "-d",
                            f"file://{dest}",
                        ],
                        timeout=10,
                    )
                    self._log(f"[PUSH] Đã gửi thành công: {dest}")
                else:
                    self._log(f"[PUSH] Thất bại ({p.name}): {res.stderr.strip()}")

        threading.Thread(target=worker, daemon=True).start()

    def _flush_vm_ram_async(self) -> None:
        def worker() -> None:
            try:
                self._run_adb(["shell", "am", "kill-all"], timeout=10)
                self._run_adb(["shell", "cmd", "package", "trim-caches", "128M"], timeout=15)
                self._run_adb(["shell", "su", "-c", "sync && echo 3 > /proc/sys/vm/drop_caches"], timeout=10)
                self._log("[RAM CLEAN] Đã dọn dẹp tiến trình nền, cache gói và kernel pagecache.")
            except Exception as exc:
                self._log(f"[RAM CLEAN] Lỗi: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    def _toggle_nav_bar_async(self) -> None:
        self.nav_gesture_mode = not self.nav_gesture_mode
        target_overlay = (
            "com.android.internal.systemui.navbar.gestural"
            if self.nav_gesture_mode
            else "com.android.internal.systemui.navbar.threebutton"
        )
        other_overlay = (
            "com.android.internal.systemui.navbar.threebutton"
            if self.nav_gesture_mode
            else "com.android.internal.systemui.navbar.gestural"
        )

        def worker() -> None:
            try:
                self._run_adb(["shell", "cmd", "overlay", "disable", other_overlay], timeout=10)
                self._run_adb(["shell", "cmd", "overlay", "enable", target_overlay], timeout=10)
                mode_name = "Cử chỉ toàn màn hình" if self.nav_gesture_mode else "3 nút truyền thống"
                self._log(f"[NAV] Đã chuyển thanh điều hướng sang: {mode_name}.")
            except Exception as exc:
                self._log(f"[NAV] Lỗi đổi thanh điều hướng: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    # --------------------------------------------------------------------------
    # Clean Shutdown
    # --------------------------------------------------------------------------
    def _on_app_close(self) -> None:
        if self.vm_state != "idle":
            if not messagebox.askyesno(
                "Xác nhận thoát",
                "Máy ảo đang chạy. Bạn có muốn dừng máy ảo và thoát an toàn không?",
            ):
                return

            def shutdown_and_exit() -> None:
                self._stop_vm_worker()
                self.after(0, self._finalize_exit)

            self._set_state("stopping", "TRẠNG THÁI: ĐANG ĐÓNG AN TOÀN...", "#F59E0B")
            threading.Thread(target=shutdown_and_exit, daemon=True).start()
            return
        self._finalize_exit()

    def _finalize_exit(self) -> None:
        self.job_guard.close()
        self.destroy()


if __name__ == "__main__":
    app = PixelOSLauncherApp()
    app.mainloop()
