#!/usr/bin/env python3
"""
Resolves and prepares Windows x64 Portable VM components:
1. Pinned Android Emulator v32.1.15 (Build 10696886) with v31.3.15 fallback
   (verified HTTP 200, ARM64 TCG support + SwiftShader DLLs copied into QEMU folder)
2. Latest Windows platform-tools (placed under emulator/platform-tools/adb.exe)
3. Official AOSP ARM64 (arm64-v8a) system image into rom_data/ with a GKI kernel whose
   exact KMI matches an available prebuilt LKM module in official tiann/KernelSU releases
4. Extracts & patches vendor/ramdisk (strips conflicting product/system_ext mounts,
   relocates init.ranchu.adb.setup.sh -> /vendor/bin with SELinux xattr, enables ADB props),
   assembles GPT+AVB(disabled)+super rom_data/system.img + GPT rom_data/vendor.img,
   and writes matching API-level SDK skeleton (omitting VerifiedBootParams.textproto).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import lpmake_gpt  # noqa: E402

EMULATOR_TRACK_CANDIDATES = {
    "auto-37-to-32": [
        ("37.3.10", "https://dl.google.com/android/repository/emulator-windows_x64-16970787.zip"),
        ("32.1.15", "https://dl.google.com/android/repository/emulator-windows_x64-10696886.zip"),
        ("31.3.15", "https://dl.google.com/android/repository/emulator-windows_x64-9322596.zip"),
    ],
    "v37.3.10": [
        ("37.3.10", "https://dl.google.com/android/repository/emulator-windows_x64-16970787.zip"),
        ("32.1.15", "https://dl.google.com/android/repository/emulator-windows_x64-10696886.zip"),
    ],
    "v32.1.15": [
        ("32.1.15", "https://dl.google.com/android/repository/emulator-windows_x64-10696886.zip"),
        ("31.3.15", "https://dl.google.com/android/repository/emulator-windows_x64-9322596.zip"),
    ],
}

REPO_XML_URLS = [
    "https://dl.google.com/android/repository/repository2-3.xml",
    "https://dl.google.com/android/repository/repository2-1.xml",
]
REPO_BASE = "https://dl.google.com/android/repository/"

SYSIMG_SOURCES = [
    (
        "aosp-default",
        "https://dl.google.com/android/repository/sys-img/android/",
        [
            "https://dl.google.com/android/repository/sys-img/android/sys-img2-3.xml",
            "https://dl.google.com/android/repository/sys-img/android/sys-img2-1.xml",
        ],
    ),
    (
        "google-apis",
        "https://dl.google.com/android/repository/sys-img/google_apis/",
        [
            "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml",
            "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-1.xml",
        ],
    ),
]
KSU_RELEASES_API = "https://api.github.com/repos/tiann/KernelSU/releases?per_page=20"


def fetch_bytes(url: str, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(
        url,
        headers=headers or {"User-Agent": "AndroidSDK-Resolver/1.0"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def check_http_200(url: str) -> int:
    req = urllib.request.Request(
        url,
        method="HEAD",
        headers={"User-Agent": "AndroidSDK-Resolver/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return int(resp.status)
    except Exception as exc:
        print(f"HEAD check failed for {url}: {exc}")
        return 0


def download_file(url: str, dest: str, expected_sha1: str | None = None) -> None:
    print(f"Downloading {url} -> {dest}")
    subprocess.run(
        ["curl", "-fL", "--retry", "5", "--retry-delay", "3", "-o", dest, url],
        check=True,
    )
    if expected_sha1:
        h = hashlib.sha1()
        with open(dest, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        actual = h.hexdigest().lower()
        if actual != expected_sha1.lower():
            raise RuntimeError(
                f"SHA-1 mismatch for {dest}: expected {expected_sha1}, got {actual}"
            )
        print(f"SHA-1 verified: {actual}")


def parse_xml_first_available(urls: list[str]) -> ET.Element:
    last_err = None
    for url in urls:
        try:
            data = fetch_bytes(url)
            return ET.fromstring(data)
        except Exception as exc:
            print(f"Warning: failed to fetch {url}: {exc}")
            last_err = exc
    raise RuntimeError(f"All XML URLs failed: {last_err}")


def list_windows_packages(
    root: ET.Element, pkg_path: str
) -> list[tuple[str, str, str]]:
    stable_candidates: list[tuple[tuple[int, int, int], str, str, str]] = []
    other_candidates: list[tuple[tuple[int, int, int], str, str, str]] = []

    for pkg in root.findall(".//remotePackage"):
        if pkg.attrib.get("path") != pkg_path:
            continue
        channel = pkg.find("./channelRef")
        channel_ref = channel.attrib.get("ref") if channel is not None else "channel-0"
        rev_el = pkg.find("./revision")
        rev = (
            (
                int(rev_el.findtext("major", "0")),
                int(rev_el.findtext("minor", "0")),
                int(rev_el.findtext("micro", "0")),
            )
            if rev_el is not None
            else (0, 0, 0)
        )
        for arch in pkg.findall(".//archive"):
            host_os = arch.findtext("./host-os", "")
            if host_os != "windows":
                continue
            comp = arch.find("./complete")
            if comp is None:
                continue
            url_part = comp.findtext("./url", "").strip()
            checksum = comp.findtext("./checksum", "").strip()
            if not url_part:
                continue
            full_url = url_part if url_part.startswith("http") else REPO_BASE + url_part
            entry = (rev, full_url, checksum, ".".join(map(str, rev)))
            if channel_ref in ("channel-0", None, ""):
                stable_candidates.append(entry)
            else:
                other_candidates.append(entry)

    stable_candidates.sort(key=lambda item: item[0], reverse=True)
    other_candidates.sort(key=lambda item: item[0], reverse=True)
    combined = stable_candidates if stable_candidates else other_candidates
    if not combined:
        raise RuntimeError(
            f"Could not find Windows package for '{pkg_path}' in Google SDK XML."
        )
    return [(url, checksum, ver) for _, url, checksum, ver in combined]


def list_arm64_sysimgs(
    root: ET.Element, api_order: list[int], base_url: str, source_name: str
) -> list[dict]:
    candidates = []
    for pkg in root.findall(".//remotePackage"):
        path_attr = pkg.attrib.get("path", "")
        if "arm64-v8a" not in path_attr:
            continue
        abi = pkg.findtext(".//abi", "")
        if abi != "arm64-v8a":
            continue
        api_text = pkg.findtext(".//api-level", "0").strip()
        try:
            api_level = int(float(api_text))
        except ValueError:
            continue
        if api_level not in api_order:
            continue
        rev_el = pkg.find("./revision")
        rev = (
            (
                int(rev_el.findtext("major", "0")),
                int(rev_el.findtext("minor", "0")),
                int(rev_el.findtext("micro", "0")),
            )
            if rev_el is not None
            else (0, 0, 0)
        )
        comp = pkg.find(".//archive/complete")
        if comp is None:
            continue
        url_part = comp.findtext("./url", "").strip()
        checksum = comp.findtext("./checksum", "").strip()
        if not url_part:
            continue
        full_url = url_part if url_part.startswith("http") else base_url + url_part
        candidates.append(
            {
                "source": source_name,
                "api": api_level,
                "path": path_attr,
                "rev": rev,
                "url": full_url,
                "checksum": checksum,
            }
        )
    order_index = {api: idx for idx, api in enumerate(api_order)}
    candidates.sort(key=lambda c: (order_index[c["api"]], tuple(-x for x in c["rev"])))
    return candidates


def extract_kmi_from_kernel(kernel_path: str) -> str:
    with open(kernel_path, "rb") as f:
        raw = f.read()

    blobs = [raw]

    search_from = 0
    gz_attempts = 0
    while gz_attempts < 12:
        gz_idx = raw.find(b"\x1f\x8b\x08", search_from)
        if gz_idx == -1:
            break
        gz_attempts += 1
        try:
            decompressed = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(
                raw[gz_idx:]
            )
            if decompressed:
                blobs.append(decompressed)
        except Exception:
            pass
        search_from = gz_idx + 1

    for lz4_magic in (b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18"):
        lz4_idx = raw.find(lz4_magic)
        if lz4_idx != -1:
            try:
                proc = subprocess.run(
                    ["lz4", "-d", "-c"],
                    input=raw[lz4_idx:],
                    capture_output=True,
                    check=False,
                )
                if proc.stdout:
                    blobs.append(proc.stdout)
            except Exception:
                pass

    pattern = re.compile(rb"Linux version (\d+)\.(\d+)\.(\d+)-(android\d+)-(\d+)")
    for blob in blobs:
        m = pattern.search(blob)
        if m:
            major = m.group(1).decode()
            minor = m.group(2).decode()
            android_ver = m.group(4).decode()
            kmi = f"{android_ver}-{major}.{minor}"
            full_banner = m.group(0).decode(errors="replace")
            print(f"Detected kernel banner: {full_banner}")
            print(f"Extracted KMI string: {kmi}")
            return kmi
    raise RuntimeError(f"Failed to extract GKI KMI string from {kernel_path}")


def fetch_official_ksu_assets(kmi: str) -> dict | None:
    headers = {"User-Agent": "PixelOS-Portable-Builder/1.0"}
    gh_token = os.environ.get("GITHUB_TOKEN", "")
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    releases = json.loads(fetch_bytes(KSU_RELEASES_API, headers=headers))
    checked_tags = []
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        checked_tags.append(rel.get("tag_name", "?"))
        assets = rel.get("assets", [])
        ko_asset = None
        ksud_asset = None
        apk_asset = None
        for a in assets:
            name = a.get("name", "")
            if (
                name.endswith("_kernelsu.ko")
                and "x86_64" not in name
                and "riscv64" not in name
                and (
                    name == f"{kmi}_kernelsu.ko"
                    or name.startswith(f"lkm-aarch64-{kmi}_")
                    or name.startswith(f"lkm-aarch64-{kmi}-")
                    or re.search(rf"(^|[^0-9]){re.escape(kmi)}([^0-9]|$)", name)
                )
            ):
                if ko_asset is None or "aarch64" in name or "arm64" in name:
                    ko_asset = a
            elif (
                "ksud" in name
                and "x86_64" in name
                and "linux" in name
                and "musl" in name
                and not name.endswith((".asc", ".sha256", ".sig"))
            ):
                ksud_asset = a
            elif (
                not ksud_asset
                and "ksud" in name
                and ("x86_64" in name or "amd64" in name)
                and "linux" in name
                and "android" not in name
                and not name.endswith((".asc", ".sha256", ".sig"))
            ):
                ksud_asset = a
            elif name.startswith("KernelSU_") and name.endswith(".apk"):
                if apk_asset is None or "debug" not in name.lower():
                    apk_asset = a
        if ko_asset and ksud_asset and apk_asset:
            return {
                "tag": rel["tag_name"],
                "ko_url": ko_asset["browser_download_url"],
                "ko_name": ko_asset["name"],
                "ksud_url": ksud_asset["browser_download_url"],
                "ksud_name": ksud_asset["name"],
                "apk_url": apk_asset["browser_download_url"],
                "apk_name": apk_asset["name"],
            }
    print(f"Checked tiann/KernelSU releases {checked_tags} for KMI '{kmi}': no complete LKM asset triple found.")
    return None


# ==============================================================================
# Multi-Stream Ramdisk (LZ4 Legacy / Frame / Gzip / CPIO) & Vendor Patch Helpers
# ==============================================================================
def _lz4_decompress_block(src: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while i < n:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0:
            raise ValueError("Invalid LZ4 offset 0")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while i < n:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - offset
        for j in range(match_len):
            out.append(out[start + j])
    return bytes(out)


def _decode_ramdisk_streams(raw: bytes) -> list[bytes]:
    """Decodes concatenated LZ4-legacy, LZ4-frame, gzip, or raw CPIO streams."""
    if raw.startswith(b"\x02\x21\x4c\x18"):
        streams: list[bytes] = []
        pos = 0
        while pos + 4 <= len(raw) and raw[pos : pos + 4] == b"\x02\x21\x4c\x18":
            pos += 4
            cur = bytearray()
            while pos + 4 <= len(raw):
                if raw[pos : pos + 4] == b"\x02\x21\x4c\x18":
                    break
                blk_sz = struct.unpack_from("<I", raw, pos)[0]
                if blk_sz == 0 or blk_sz > 8 * 1024 * 1024 or pos + 4 + blk_sz > len(raw):
                    break
                pos += 4
                cur.extend(_lz4_decompress_block(raw[pos : pos + blk_sz]))
                pos += blk_sz
            streams.append(bytes(cur))
        return streams
    if raw.startswith(b"\x04\x22\x4d\x18"):
        proc = subprocess.run(["lz4", "-d", "-c"], input=raw, capture_output=True, check=True)
        return [proc.stdout]
    if raw.startswith(b"\x1f\x8b"):
        return [gzip.decompress(raw)]
    if raw.startswith(b"070701"):
        return [raw]
    raise RuntimeError(f"Unsupported ramdisk magic: {raw[:8].hex()}")


def _parse_cpio_newc(blob: bytes) -> list[tuple[list[int], str, bytes]]:
    entries: list[tuple[list[int], str, bytes]] = []
    pos = 0
    n = len(blob)
    while pos + 110 <= n:
        hdr = blob[pos : pos + 110]
        if hdr[:6] != b"070701":
            pos += 1
            continue
        vals = [int(hdr[6 + i * 8 : 6 + (i + 1) * 8], 16) for i in range(13)]
        fsize = vals[6]
        namesize = vals[11]
        name_start = pos + 110
        name_bytes = blob[name_start : name_start + namesize]
        name = name_bytes.rstrip(b"\x00").decode("utf-8", errors="replace")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + fsize
        pos = (data_end + 3) & ~3
        if name == "TRAILER!!!":
            continue
        entries.append((vals, name, blob[data_start:data_end]))
    return entries


def _build_cpio_newc(entries: list[tuple[list[int], str, bytes]]) -> bytes:
    out = bytearray()
    for vals, name, data in entries:
        name_b = name.encode("utf-8") + b"\x00"
        vals_out = list(vals)
        vals_out[6] = len(data)
        vals_out[11] = len(name_b)
        vals_out[12] = 0
        hdr = b"070701" + "".join(f"{v:08x}" for v in vals_out).encode("ascii")
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4 != 0:
            out.append(0)
        out.extend(data)
        while len(out) % 4 != 0:
            out.append(0)
    trailer_name = b"TRAILER!!!\x00"
    trailer_vals = [0] * 13
    trailer_vals[3] = 1
    trailer_vals[11] = len(trailer_name)
    out.extend(b"070701" + "".join(f"{v:08x}" for v in trailer_vals).encode("ascii"))
    out.extend(trailer_name)
    while len(out) % 512 != 0:
        out.append(0)
    return bytes(out)


def filter_fstab_for_gsi(fstab_text: str, keep_system_dlkm: bool) -> str:
    """
    Removes product and system_ext logical mount entries so the GSI's bundled
    /system/product and /system/system_ext are never shadowed or failed in first_stage_init.
    """
    drop_parts = {"product", "/product", "system_ext", "/system_ext"}
    if not keep_system_dlkm:
        drop_parts.update({"system_dlkm", "/system_dlkm"})

    kept_lines: list[str] = []
    removed = 0
    for line in fstab_text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            cols = stripped.split()
            if len(cols) >= 2 and (cols[0] in drop_parts or cols[1] in drop_parts):
                removed += 1
                continue
        kept_lines.append(line)
    print(f"Filtered fstab.ranchu: removed {removed} conflicting logical partition mount line(s).")
    return "\n".join(kept_lines) + "\n"


def patch_ramdisk_fstab(ramdisk_path: str, filtered_fstab: bytes) -> None:
    raw = Path(ramdisk_path).read_bytes()
    streams = _decode_ramdisk_streams(raw)
    all_entries: list[tuple[list[int], str, bytes]] = []
    for s in streams:
        all_entries.extend(_parse_cpio_newc(s))

    replaced = False
    new_entries: list[tuple[list[int], str, bytes]] = []
    for vals, name, data in all_entries:
        if name in ("first_stage_ramdisk/fstab.ranchu", "fstab.ranchu"):
            new_entries.append((vals, name, filtered_fstab))
            replaced = True
        else:
            new_entries.append((vals, name, data))

    if not replaced:
        vals = [0, 0o100644, 0, 0, 1, 0, len(filtered_fstab), 0, 0, 0, 0, 0, 0]
        new_entries.append((vals, "first_stage_ramdisk/fstab.ranchu", filtered_fstab))

    cpio_bytes = _build_cpio_newc(new_entries)
    if shutil.which("lz4"):
        proc = subprocess.run(["lz4", "-l", "-c"], input=cpio_bytes, capture_output=True, check=True)
        Path(ramdisk_path).write_bytes(proc.stdout)
        print(f"Repacked {ramdisk_path} as single-stream LZ4-legacy ({len(proc.stdout)} bytes, entries={len(new_entries)}).")
    else:
        gz_bytes = gzip.compress(cpio_bytes, mtime=0)
        Path(ramdisk_path).write_bytes(gz_bytes)
        print(f"Repacked {ramdisk_path} as gzip ({len(gz_bytes)} bytes, entries={len(new_entries)}).")


def _debugfs_cat(ext4_path: str, inner_path: str) -> bytes:
    proc = subprocess.run(
        ["debugfs", "-R", f"cat {inner_path}", ext4_path],
        capture_output=True,
        check=False,
    )
    return proc.stdout


def _debugfs_get_selinux(ext4_path: str, inner_path: str, default_ctx: str) -> str:
    proc = subprocess.run(
        ["debugfs", "-R", f"ea_get {inner_path} security.selinux", ext4_path],
        capture_output=True,
        text=True,
        check=False,
    )
    m = re.search(r'"(u:object_r:[^"\\]+)', proc.stdout or "")
    return m.group(1) if m else default_ctx


def _debugfs_write_file(
    ext4_path: str,
    inner_path: str,
    content: bytes,
    mode_octal: str,
    uid: int,
    gid: int,
    selinux_ctx: str,
) -> None:
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(content)
        tmp_host = tf.name
    try:
        cmds = "\n".join(
            [
                f"rm {inner_path}",
                f"write {tmp_host} {inner_path}",
                f"set_inode_field {inner_path} mode {mode_octal}",
                f"set_inode_field {inner_path} uid {uid}",
                f"set_inode_field {inner_path} gid {gid}",
                f'ea_set {inner_path} security.selinux "{selinux_ctx}\\000"',
            ]
        ) + "\n"
        subprocess.run(["debugfs", "-w", ext4_path], input=cmds, text=True, capture_output=True, check=True)
    finally:
        if os.path.exists(tmp_host):
            os.remove(tmp_host)


def _expand_ext4_image(ext4_path: str, extra_mb: int = 24) -> None:
    """Safely grows an ext4 image so debugfs writes (e.g. precompiled_sepolicy) never run out of blocks."""
    subprocess.run(["e2fsck", "-fy", ext4_path], capture_output=True, text=True, check=False)
    cur_size = os.path.getsize(ext4_path)
    new_size = ((cur_size + extra_mb * 1024 * 1024 + 4095) // 4096) * 4096
    with open(ext4_path, "r+b") as f:
        f.truncate(new_size)
    res = subprocess.run(["resize2fs", ext4_path], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"resize2fs failed on {ext4_path}: {res.stdout} {res.stderr}")
    print(f"Expanded {os.path.basename(ext4_path)} by +{extra_mb}MB -> {new_size} bytes via resize2fs.")


def _debugfs_rm_if_exists(ext4_path: str, inner_path: str) -> None:
    subprocess.run(
        ["debugfs", "-w", ext4_path],
        input=f"rm {inner_path}\n",
        text=True,
        capture_output=True,
        check=False,
    )


def _extract_fs_subdir(img_path: str, inner_dir: str, dest_dir: Path) -> bool:
    """Extracts a directory tree from an ext4 or erofs partition image without root/mount."""
    if not os.path.isfile(img_path):
        return False
    with open(img_path, "rb") as f:
        hdr = f.read(2048)

    if len(hdr) >= 1082 and hdr[1080:1082] == b"\x53\xef":
        dump_pairs: list[tuple[str, Path]] = []

        def _walk_ext4(cur_inner: str, cur_out: Path) -> None:
            proc = subprocess.run(
                ["debugfs", "-R", f"ls -p {cur_inner}", img_path],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return
            for raw_line in proc.stdout.splitlines():
                line = raw_line.strip()
                if not line.startswith("/"):
                    continue
                parts = line.split("/")
                if len(parts) < 7:
                    continue
                mode, name = parts[2], parts[5]
                if not name or name in (".", ".."):
                    continue
                child_inner = f"{cur_inner}/{name}" if cur_inner else name
                child_out = cur_out / name
                if mode.startswith("04"):
                    _walk_ext4(child_inner, child_out)
                elif mode.startswith("10"):
                    child_out.parent.mkdir(parents=True, exist_ok=True)
                    dump_pairs.append((child_inner, child_out))

        _walk_ext4(inner_dir.strip("/"), dest_dir)
        if not dump_pairs:
            return False

        for i in range(0, len(dump_pairs), 128):
            chunk = dump_pairs[i : i + 128]
            cmds = "\n".join(f'dump "{src}" "{dst}"' for src, dst in chunk) + "\n"
            subprocess.run(["debugfs", img_path], input=cmds, text=True, capture_output=True, check=False)
        return any(dst.is_file() for _, dst in dump_pairs)

    if len(hdr) >= 1028 and hdr[1024:1028] == b"\xe2\xe1\xf5\xe0":
        with tempfile.TemporaryDirectory() as tmpd:
            extracted_root = Path(tmpd)
            clean_sub = inner_dir.strip("/")
            ok_extract = False
            if shutil.which("fsck.erofs"):
                help_out = subprocess.run(
                    ["fsck.erofs", "--help"], capture_output=True, text=True, check=False
                )
                help_text = (help_out.stdout or "") + (help_out.stderr or "")
                cmd = ["fsck.erofs", f"--extract={extracted_root}"]
                if "--path" in help_text:
                    cmd.append(f"--path={clean_sub}")
                cmd.append(img_path)
                subprocess.run(cmd, capture_output=True, check=False)
                if (extracted_root / clean_sub).is_dir():
                    ok_extract = True
                elif "--path" in help_text:
                    subprocess.run(
                        ["fsck.erofs", f"--extract={extracted_root}", img_path],
                        capture_output=True,
                        check=False,
                    )
                    ok_extract = (extracted_root / clean_sub).is_dir()
            elif shutil.which("extract.erofs"):
                subprocess.run(
                    ["extract.erofs", "-i", img_path, "-o", str(extracted_root), "-x", clean_sub],
                    capture_output=True,
                    check=False,
                )
                ok_extract = (extracted_root / clean_sub).is_dir()

            cand = extracted_root / clean_sub
            if ok_extract and cand.is_dir():
                shutil.copytree(cand, dest_dir, dirs_exist_ok=True)
                return any(dest_dir.rglob("*"))
    return False


def extract_adb_scripts(system_ext_img: str | None) -> dict[str, bytes]:
    fallbacks = {
        "init.ranchu.adb.setup.sh": b"#!/system/bin/sh\nsetprop sys.usb.config adb\n",
        "init.adb-setup.ranchu.sh": b"#!/system/bin/sh\nsetprop sys.usb.config adb\n",
        "init.adb-start.ranchu.sh": b"#!/system/bin/sh\nstart adbd\n",
    }
    scripts = dict(fallbacks)
    if not system_ext_img or not os.path.isfile(system_ext_img):
        return scripts

    with tempfile.TemporaryDirectory() as tmpd:
        bin_dir = Path(tmpd) / "bin"
        if _extract_fs_subdir(system_ext_img, "bin", bin_dir):
            for name in list(fallbacks.keys()):
                cand = bin_dir / name
                if cand.is_file() and cand.stat().st_size > 0:
                    data = cand.read_bytes()
                    if data.startswith(b"#!"):
                        scripts[name] = data
                        print(f"Extracted bin/{name} from system_ext ({len(data)} bytes).")
    return scripts


def patch_vendor_ext4(
    vendor_part_path: str,
    keep_system_dlkm: bool,
    adb_scripts: dict[str, bytes],
) -> bytes:
    """
    Patches vendor partition ext4 in-place via debugfs and returns filtered fstab.ranchu bytes.
    """
    with open(vendor_part_path, "rb") as f:
        f.seek(1080)
        magic = f.read(2)
    if magic != b"\x53\xef":
        raise RuntimeError(f"Expected ext4 vendor partition, got magic {magic.hex()}")

    _expand_ext4_image(vendor_part_path, extra_mb=24)

    orig_fstab = _debugfs_cat(vendor_part_path, "etc/fstab.ranchu").decode("utf-8", errors="replace")
    if not orig_fstab.strip():
        raise RuntimeError("vendor etc/fstab.ranchu was empty or unreadable")
    filtered_fstab_bytes = filter_fstab_for_gsi(orig_fstab, keep_system_dlkm=keep_system_dlkm).encode("utf-8")

    fstab_ctx = _debugfs_get_selinux(vendor_part_path, "etc/fstab.ranchu", "u:object_r:vendor_configs_file:s0")
    _debugfs_write_file(vendor_part_path, "etc/fstab.ranchu", filtered_fstab_bytes, "0100644", 0, 0, fstab_ctx)

    # Relocate /system_ext/bin/init*.ranchu*.sh -> /vendor/bin/init*.ranchu*.sh (API 34-37)
    for script_name, script_bytes in adb_scripts.items():
        _debugfs_write_file(
            vendor_part_path,
            f"bin/{script_name}",
            script_bytes,
            "0100755",
            0,
            2000,
            "u:object_r:goldfish_system_setup_exec:s0",
        )

    rc_ctx = _debugfs_get_selinux(vendor_part_path, "etc/init/hw/init.ranchu.rc", "u:object_r:vendor_configs_file:s0")
    rc_text = _debugfs_cat(vendor_part_path, "etc/init/hw/init.ranchu.rc").decode("utf-8", errors="replace")
    rc_updated = rc_text
    for script_name in adb_scripts:
        rc_updated = rc_updated.replace(f"/system_ext/bin/{script_name}", f"/vendor/bin/{script_name}")
    if rc_updated != rc_text:
        _debugfs_write_file(
            vendor_part_path,
            "etc/init/hw/init.ranchu.rc",
            rc_updated.encode("utf-8"),
            "0100644",
            0,
            0,
            rc_ctx,
        )

    fc_ctx = _debugfs_get_selinux(
        vendor_part_path, "etc/selinux/vendor_file_contexts", "u:object_r:vendor_configs_file:s0"
    )
    fc_text = _debugfs_cat(vendor_part_path, "etc/selinux/vendor_file_contexts").decode("utf-8", errors="replace")
    fc_changed = False
    for script_name in adb_scripts:
        escaped_path = "/vendor/bin/" + script_name.replace(".", "\\.")
        if escaped_path not in fc_text:
            fc_text = fc_text.rstrip("\n") + f"\n{escaped_path}\tu:object_r:goldfish_system_setup_exec:s0\n"
            fc_changed = True
    if fc_changed:
        _debugfs_write_file(
            vendor_part_path,
            "etc/selinux/vendor_file_contexts",
            fc_text.encode("utf-8"),
            "0100644",
            0,
            0,
            fc_ctx,
        )

    bp_ctx = _debugfs_get_selinux(vendor_part_path, "build.prop", "u:object_r:vendor_file:s0")
    bp_text = _debugfs_cat(vendor_part_path, "build.prop").decode("utf-8", errors="replace")
    bp_lines = [ln for ln in bp_text.splitlines() if not ln.startswith(("persist.sys.usb.config=", "sys.usb.config=", "ro.adb.secure=", "ro.debuggable="))]
    bp_lines.extend([
        "persist.sys.usb.config=adb",
        "sys.usb.config=adb",
        "ro.adb.secure=0",
        "ro.debuggable=1",
    ])
    _debugfs_write_file(
        vendor_part_path,
        "build.prop",
        ("\n".join(bp_lines) + "\n").encode("utf-8"),
        "0100644",
        0,
        0,
        bp_ctx,
    )

    fsck = subprocess.run(["e2fsck", "-fy", vendor_part_path], capture_output=True, text=True, check=False)
    if fsck.returncode >= 4:
        raise RuntimeError(f"e2fsck failed on patched vendor partition (rc={fsck.returncode}): {fsck.stdout} {fsck.stderr}")
    print(f"Patched vendor partition cleanly (e2fsck rc={fsck.returncode}).")
    return filtered_fstab_bytes


def compile_and_sync_sepolicy(gsi_system_path: str, vendor_part_path: str, workdir: str) -> None:
    """
    Precompiles GSI + Ranchu vendor SEPolicy into vendor/etc/selinux/precompiled_sepolicy
    using host secilc and syncs .sha256 stamp files so Android second-stage init never
    invokes /system/bin/secilc at boot (preventing custom-ROM secilc EL0 SIGSEGV).
    """
    secilc_bin = shutil.which("secilc")
    if not secilc_bin:
        raise RuntimeError("Missing host 'secilc' binary (required to precompile SELinux policy in CI).")

    se_work = Path(workdir) / "sepolicy_precompile"
    if se_work.exists():
        shutil.rmtree(se_work)
    vendor_se = se_work / "vendor"
    sys_se = se_work / "system"
    sys_ext_se = se_work / "system_ext"
    prod_se = se_work / "product"
    for d in (vendor_se, sys_se, sys_ext_se, prod_se):
        d.mkdir(parents=True, exist_ok=True)

    if not _extract_fs_subdir(vendor_part_path, "etc/selinux", vendor_se):
        raise RuntimeError("Failed to extract etc/selinux from vendor partition.")

    sys_ok = False
    for cand in ("system/etc/selinux", "etc/selinux"):
        if _extract_fs_subdir(gsi_system_path, cand, sys_se):
            sys_ok = True
            break
    if not sys_ok:
        raise RuntimeError("Failed to extract plat_sepolicy CIL files from GSI system image.")

    for cand in ("system/system_ext/etc/selinux", "system_ext/etc/selinux"):
        if _extract_fs_subdir(gsi_system_path, cand, sys_ext_se):
            break
    for cand in ("system/product/etc/selinux", "product/etc/selinux"):
        if _extract_fs_subdir(gsi_system_path, cand, prod_se):
            break

    plat_vers_file = vendor_se / "plat_sepolicy_vers.txt"
    if not plat_vers_file.is_file():
        raise RuntimeError("vendor etc/selinux/plat_sepolicy_vers.txt not found")
    plat_vers = plat_vers_file.read_text(encoding="utf-8", errors="replace").strip()

    genfs_vers_file = vendor_se / "genfs_labels_version.txt"
    genfs_vers = (
        genfs_vers_file.read_text(encoding="utf-8", errors="replace").strip()
        if genfs_vers_file.is_file()
        else plat_vers
    )

    policy_vers = 33
    orig_precompiled = vendor_se / "precompiled_sepolicy"
    if orig_precompiled.is_file():
        hdr = orig_precompiled.read_bytes()[:20]
        if len(hdr) >= 16 and hdr[:4] == b"\x8c\x7c\xff\xf9":
            parsed_ver = struct.unpack_from("<I", hdr, 12)[0]
            if 15 <= parsed_ver <= 45:
                policy_vers = parsed_ver

    plat_cil = sys_se / "plat_sepolicy.cil"
    if not plat_cil.is_file():
        raise RuntimeError(f"GSI missing plat_sepolicy.cil in {sys_se}")

    genfs_cil = sys_se / f"plat_sepolicy_genfs_{genfs_vers}.cil"
    if not genfs_cil.is_file():
        alt_genfs = sys_se / f"plat_sepolicy_genfs_{plat_vers}.cil"
        genfs_cil = alt_genfs if alt_genfs.is_file() else None  # type: ignore[assignment]

    def _collect_mapping(base: Path) -> list[Path]:
        res: list[Path] = []
        m = base / "mapping" / f"{plat_vers}.cil"
        c = base / "mapping" / f"{plat_vers}.compat.cil"
        if m.is_file():
            res.append(m)
        if c.is_file():
            res.append(c)
        return res

    plat_maps = _collect_mapping(sys_se)
    sys_ext_cil = sys_ext_se / "system_ext_sepolicy.cil"
    sys_ext_maps = _collect_mapping(sys_ext_se)
    prod_cil = prod_se / "product_sepolicy.cil"
    prod_maps = _collect_mapping(prod_se)

    vendor_cils = [
        p
        for p in (
            vendor_se / "plat_pub_versioned.cil",
            vendor_se / "vendor_sepolicy.cil",
            vendor_se / "odm_sepolicy.cil",
        )
        if p.is_file()
    ]

    core_cils = [p for p in [plat_cil, genfs_cil, *plat_maps] if p is not None and p.is_file()]
    sys_ext_part = [p for p in [sys_ext_cil if sys_ext_cil.is_file() else None, *sys_ext_maps] if p is not None]
    prod_part = [p for p in [prod_cil if prod_cil.is_file() else None, *prod_maps] if p is not None]

    tiers: list[tuple[str, list[Path]]] = [
        ("full (plat+system_ext+product+vendor)", core_cils + sys_ext_part + prod_part + vendor_cils),
        ("system+system_ext+vendor", core_cils + sys_ext_part + vendor_cils),
        ("core (plat+vendor)", core_cils + vendor_cils),
    ]

    out_policy = se_work / "compiled_sepolicy"
    compiled_tier = None
    last_err = ""
    ver_candidates = [policy_vers] + [v for v in (33, 32, 30) if v != policy_vers]

    seen_lists: set[tuple[str, ...]] = set()
    for tier_name, cil_list in tiers:
        key = tuple(str(p) for p in cil_list)
        if key in seen_lists or not cil_list:
            continue
        seen_lists.add(key)
        for pver in ver_candidates:
            if out_policy.exists():
                out_policy.unlink()
            cmd = [
                secilc_bin,
                "-m",
                "-M",
                "true",
                "-G",
                "-N",
                "-c",
                str(pver),
                "-f",
                "/dev/null",
                "-o",
                str(out_policy),
                *[str(p) for p in cil_list],
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode == 0 and out_policy.is_file():
                blob = out_policy.read_bytes()
                if len(blob) > 1024 and blob[:4] == b"\x8c\x7c\xff\xf9":
                    compiled_tier = f"{tier_name}, policyvers={pver}, plat_vers={plat_vers}, size={len(blob)}"
                    break
            last_err = f"[{tier_name} c={pver}] rc={proc.returncode}: {(proc.stderr or proc.stdout).strip()[:400]}"
            if "Invalid policy version" not in (proc.stderr or ""):
                break
        if compiled_tier:
            break

    if not compiled_tier:
        raise RuntimeError(f"secilc precompilation failed across all tiers. Last error: {last_err}")

    print(f"Precompiled SELinux binary cleanly: {compiled_tier}")

    se_ctx = _debugfs_get_selinux(
        vendor_part_path, "etc/selinux/precompiled_sepolicy", "u:object_r:vendor_configs_file:s0"
    )
    _debugfs_write_file(
        vendor_part_path,
        "etc/selinux/precompiled_sepolicy",
        out_policy.read_bytes(),
        "0100644",
        0,
        0,
        se_ctx,
    )

    plat_sha = sys_se / "plat_sepolicy_and_mapping.sha256"
    if not plat_sha.is_file():
        raise RuntimeError(f"GSI missing plat_sepolicy_and_mapping.sha256 in {sys_se}")

    sha_mappings = [
        ("etc/selinux/precompiled_sepolicy.plat_sepolicy_and_mapping.sha256", plat_sha, True),
        (
            "etc/selinux/precompiled_sepolicy.system_ext_sepolicy_and_mapping.sha256",
            sys_ext_se / "system_ext_sepolicy_and_mapping.sha256",
            False,
        ),
        (
            "etc/selinux/precompiled_sepolicy.product_sepolicy_and_mapping.sha256",
            prod_se / "product_sepolicy_and_mapping.sha256",
            False,
        ),
    ]
    for vendor_inner, gsi_sha_file, required in sha_mappings:
        if gsi_sha_file.is_file():
            ctx = _debugfs_get_selinux(vendor_part_path, vendor_inner, "u:object_r:vendor_configs_file:s0")
            _debugfs_write_file(
                vendor_part_path,
                vendor_inner,
                gsi_sha_file.read_bytes(),
                "0100644",
                0,
                0,
                ctx,
            )
            print(f"Synced SEPolicy hash stamp: {vendor_inner}")
        elif not required:
            _debugfs_rm_if_exists(vendor_part_path, vendor_inner)

    fsck = subprocess.run(["e2fsck", "-fy", vendor_part_path], capture_output=True, text=True, check=False)
    if fsck.returncode >= 4:
        raise RuntimeError(f"e2fsck failed after SEPolicy sync (rc={fsck.returncode}): {fsck.stdout} {fsck.stderr}")

    shutil.rmtree(se_work, ignore_errors=True)



def write_sdk_skeleton(portable_dir: str, rom_data_out: str, api_level: int) -> None:
    """Pre-creates Android API-matched SDK metadata and removes VerifiedBootParams.textproto."""
    portable_path = Path(portable_dir)

    platforms_dir = portable_path / "platforms" / f"android-{api_level}"
    platforms_dir.mkdir(parents=True, exist_ok=True)
    (platforms_dir / "source.properties").write_text(
        "Pkg.UserSrc=false\n"
        "Pkg.Revision=1\n"
        f"AndroidVersion.ApiLevel={api_level}\n",
        encoding="utf-8",
    )

    pt_meta = portable_path / "platform-tools"
    pt_meta.mkdir(parents=True, exist_ok=True)
    (pt_meta / "source.properties").write_text(
        "Pkg.UserSrc=false\n"
        "Pkg.Revision=34.0.0\n",
        encoding="utf-8",
    )

    rom_path = Path(rom_data_out)
    rom_path.mkdir(parents=True, exist_ok=True)
    (rom_path / "source.properties").write_text(
        "Pkg.Revision=1\n"
        f"AndroidVersion.ApiLevel={api_level}\n"
        "SystemImage.Abi=arm64-v8a\n"
        "SystemImage.TagId=default\n",
        encoding="utf-8",
    )
    (rom_path / "build.prop").write_text(
        f"ro.build.version.sdk={api_level}\n"
        "ro.product.cpu.abi=arm64-v8a\n",
        encoding="utf-8",
    )

    avb_file = rom_path / "VerifiedBootParams.textproto"
    if avb_file.exists():
        avb_file.unlink()
    print(
        f"Created API {api_level} SDK skeleton (platforms/android-{api_level}, platform-tools, rom_data) "
        "and omitted VerifiedBootParams.textproto."
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--portable-dir", required=True)
    parser.add_argument("--gki-preference", default="auto-6.12-to-6.6-to-6.1")
    parser.add_argument("--emulator-track", default="auto-37-to-32")
    parser.add_argument("--ksu-workdir", required=True)
    args = parser.parse_args()

    os.makedirs(args.workdir, exist_ok=True)
    os.makedirs(args.ksu_workdir, exist_ok=True)
    rom_data_out = os.path.join(args.portable_dir, "rom_data")
    emu_out = os.path.join(args.portable_dir, "emulator")
    os.makedirs(rom_data_out, exist_ok=True)
    os.makedirs(emu_out, exist_ok=True)

    emu_candidates = EMULATOR_TRACK_CANDIDATES.get(
        args.emulator_track, EMULATOR_TRACK_CANDIDATES["auto-37-to-32"]
    )
    print(f"=== Step 1: Downloading Windows Emulator (track={args.emulator_track}) ===")
    emu_verified = False
    for emu_ver, emu_url in emu_candidates:
        status = check_http_200(emu_url)
        print(f"HTTP {status} for Emulator v{emu_ver}: {emu_url}")
        if status != 200:
            continue

        if os.path.exists(emu_out):
            shutil.rmtree(emu_out)
        os.makedirs(emu_out, exist_ok=True)

        emu_zip = os.path.join(args.workdir, "emulator-windows.zip")
        download_file(emu_url, emu_zip)
        with zipfile.ZipFile(emu_zip, "r") as zf:
            zf.extractall(args.portable_dir)
        os.remove(emu_zip)

        emu_path = Path(emu_out)
        emu_exe = emu_path / "emulator.exe"
        qemu_matches = sorted(
            p for p in emu_path.rglob("qemu-system-aarch64.exe")
        )
        swift_egl = emu_path / "lib64" / "gles_swiftshader" / "libEGL.dll"
        swift_gles2 = emu_path / "lib64" / "gles_swiftshader" / "libGLESv2.dll"

        if emu_exe.is_file() and qemu_matches and swift_egl.is_file() and swift_gles2.is_file():
            qemu_dir = qemu_matches[0].parent
            for dll_src in (swift_egl, swift_gles2, emu_path / "lib64" / "gles_swiftshader" / "libGLES_CM.dll"):
                if dll_src.is_file():
                    shutil.copy2(dll_src, qemu_dir / dll_src.name)
            print(f"Verified Emulator v{emu_ver}: emulator.exe & {qemu_matches[0].relative_to(emu_path)}")
            print(f"Copied SwiftShader GLES DLLs -> {qemu_dir.relative_to(emu_path)}")
            emu_verified = True
            break

        print(
            f"Emulator v{emu_ver} missing required binaries "
            f"(emu_exe={emu_exe.is_file()}, qemu={len(qemu_matches)}, "
            f"swift_egl={swift_egl.is_file()}, swift_gles2={swift_gles2.is_file()})."
        )

    if not emu_verified:
        raise RuntimeError(
            "Failed to download and verify Windows Emulator with SwiftShader & qemu-system-aarch64.exe."
        )

    repo_root = parse_xml_first_available(REPO_XML_URLS)
    pt_url, pt_sha1, pt_ver = list_windows_packages(repo_root, "platform-tools")[0]
    print(f"Found Windows platform-tools v{pt_ver}: {pt_url}")
    pt_zip = os.path.join(args.workdir, "platform-tools-windows.zip")
    download_file(pt_url, pt_zip, pt_sha1)
    with zipfile.ZipFile(pt_zip, "r") as zf:
        zf.extractall(emu_out)
    os.remove(pt_zip)

    adb_exe = os.path.join(emu_out, "platform-tools", "adb.exe")
    if not os.path.isfile(adb_exe):
        raise RuntimeError(f"Missing critical Windows ADB binary: {adb_exe}")
    print(f"Verified platform-tools adb.exe (v{pt_ver}).")

    print("=== Step 2: Resolving ARM64 ranchu system-image + matching tiann/KernelSU LKM ===")
    if args.gki_preference == "6.12-only":
        api_order = [37]
    elif args.gki_preference == "6.6-only":
        api_order = [36, 35]
    elif args.gki_preference == "6.1-only":
        api_order = [34]
    elif args.gki_preference == "auto-6.1-to-6.6":
        api_order = [34, 36, 35, 37]
    elif args.gki_preference == "auto-6.6-to-6.1":
        api_order = [36, 35, 34, 37]
    else:
        api_order = [37, 36, 35, 34]

    candidates: list[dict] = []
    for source_name, base_url, xml_urls in SYSIMG_SOURCES:
        try:
            sysimg_root = parse_xml_first_available(xml_urls)
            found = list_arm64_sysimgs(sysimg_root, api_order, base_url, source_name)
            print(f"Found {len(found)} arm64-v8a candidate(s) in '{source_name}' for APIs {api_order}")
            candidates.extend(found)
        except Exception as exc:
            print(f"Warning: skipping system-image source '{source_name}': {exc}")

    if not candidates:
        raise RuntimeError(f"No arm64-v8a system images found for APIs {api_order}")

    matched = None
    extract_tmp = os.path.join(args.workdir, "sysimg_tmp")
    for cand in candidates:
        print(f"Testing system-image [{cand['source']}] API {cand['api']} ({cand['path']})...")
        img_zip = os.path.join(args.workdir, "sysimg.zip")
        if os.path.exists(extract_tmp):
            shutil.rmtree(extract_tmp)
        os.makedirs(extract_tmp, exist_ok=True)

        download_file(cand["url"], img_zip, cand["checksum"])
        with zipfile.ZipFile(img_zip, "r") as zf:
            for member in zf.namelist():
                base = os.path.basename(member)
                # Intentionally omit VerifiedBootParams.textproto so dm-verity does not block custom GSI
                if base in (
                    "kernel-ranchu",
                    "ramdisk.img",
                    "vendor.img",
                    "encryptionkey.img",
                    "advancedFeatures.ini",
                    "system.img",
                ):
                    with zf.open(member) as src, open(os.path.join(extract_tmp, base), "wb") as dst:
                        shutil.copyfileobj(src, dst)
        os.remove(img_zip)

        kernel_path = os.path.join(extract_tmp, "kernel-ranchu")
        if not os.path.isfile(kernel_path):
            print(f"Skipping {cand['path']}: kernel-ranchu not found.")
            shutil.rmtree(extract_tmp)
            continue

        try:
            kmi = extract_kmi_from_kernel(kernel_path)
        except Exception as exc:
            print(f"Skipping {cand['path']}: {exc}")
            shutil.rmtree(extract_tmp)
            continue

        ksu_assets = fetch_official_ksu_assets(kmi)
        if ksu_assets:
            print(f"Matched KMI '{kmi}' with official tiann/KernelSU {ksu_assets['tag']}!")
            for fname in ("kernel-ranchu", "ramdisk.img", "encryptionkey.img", "advancedFeatures.ini"):
                src_f = os.path.join(extract_tmp, fname)
                if os.path.isfile(src_f):
                    shutil.move(src_f, os.path.join(rom_data_out, fname))
            matched = {"kmi": kmi, "api": cand["api"], "source": cand["source"], **ksu_assets}
            break
        else:
            print(f"No prebuilt tiann/KernelSU .ko found for KMI '{kmi}'. Falling back...")
            shutil.rmtree(extract_tmp)

    if not matched:
        raise RuntimeError("Could not find any AOSP/Google APIs ARM64 kernel matching tiann/KernelSU LKM releases.")

    print("=== Step 3: Patching vendor/ramdisk and assembling GPT+AVB(disabled)+super system.img ===")
    aosp_system = os.path.join(extract_tmp, "system.img")
    aosp_vendor = os.path.join(extract_tmp, "vendor.img")
    super_parts: dict[str, str] = {}
    if os.path.isfile(aosp_system):
        super_parts = lpmake_gpt.extract_super_partitions(aosp_system, ["system_dlkm", "system_ext"], extract_tmp)
        os.remove(aosp_system)

    adb_scripts = extract_adb_scripts(super_parts.get("system_ext"))
    if "system_ext" in super_parts and os.path.isfile(super_parts["system_ext"]):
        os.remove(super_parts["system_ext"])

    vendor_part_path = os.path.join(extract_tmp, "vendor_part.img")
    if not os.path.isfile(aosp_vendor):
        raise RuntimeError("AOSP system-image did not provide vendor.img")
    if not lpmake_gpt.extract_gpt_partition(aosp_vendor, "vendor", vendor_part_path):
        shutil.move(aosp_vendor, vendor_part_path)
    else:
        os.remove(aosp_vendor)

    system_dlkm_path = super_parts.get("system_dlkm")
    has_system_dlkm = bool(system_dlkm_path and os.path.isfile(system_dlkm_path))

    filtered_fstab = patch_vendor_ext4(
        vendor_part_path,
        keep_system_dlkm=has_system_dlkm,
        adb_scripts=adb_scripts,
    )

    gsi_system = os.path.join(rom_data_out, "gsi_system.raw")
    if not os.path.isfile(gsi_system):
        raise RuntimeError(f"Missing raw GSI partition at {gsi_system} (run inspect_gsi.sh first)")

    compile_and_sync_sepolicy(gsi_system, vendor_part_path, extract_tmp)
    lpmake_gpt.wrap_single_gpt("vendor", vendor_part_path, os.path.join(rom_data_out, "vendor.img"))

    ramdisk_img = os.path.join(rom_data_out, "ramdisk.img")
    if not os.path.isfile(ramdisk_img):
        raise RuntimeError(f"Missing ramdisk.img at {ramdisk_img}")
    patch_ramdisk_fstab(ramdisk_img, filtered_fstab)
    shutil.copy2(ramdisk_img, os.path.join(rom_data_out, "ramdisk_stock.img"))

    dyn_parts: list[tuple[str, str]] = [
        ("system", gsi_system),
        ("vendor", vendor_part_path),
    ]
    if has_system_dlkm and system_dlkm_path:
        dyn_parts.append(("system_dlkm", system_dlkm_path))

    lpmake_gpt.build_super_and_gpt(dyn_parts, os.path.join(rom_data_out, "system.img"))

    for transient in (gsi_system, vendor_part_path, system_dlkm_path):
        if transient and os.path.isfile(transient):
            os.remove(transient)
    if os.path.exists(extract_tmp):
        shutil.rmtree(extract_tmp)

    for req in ("kernel-ranchu", "ramdisk_stock.img", "system.img", "vendor.img", "encryptionkey.img"):
        p = os.path.join(rom_data_out, req)
        if not os.path.isfile(p) or os.path.getsize(p) == 0:
            raise RuntimeError(f"Missing or empty required kernel/partition file: {p}")

    write_sdk_skeleton(args.portable_dir, rom_data_out, int(matched["api"]))

    download_file(matched["ko_url"], os.path.join(args.ksu_workdir, "kernelsu.ko"))
    download_file(matched["ksud_url"], os.path.join(args.ksu_workdir, "ksud"))
    os.chmod(os.path.join(args.ksu_workdir, "ksud"), 0o755)
    download_file(matched["apk_url"], os.path.join(args.ksu_workdir, matched["apk_name"]))

    with open(os.path.join(args.ksu_workdir, "kmi.txt"), "w") as f:
        f.write(matched["kmi"])
    with open(os.path.join(args.ksu_workdir, "meta.json"), "w") as f:
        json.dump(matched, f, indent=2)


if __name__ == "__main__":
    main()
