#!/usr/bin/env bash
set -euo pipefail

PORTABLE_DIR="${1:?Missing PORTABLE_DIR}"

echo "=== Running strict Portable VM integrity assertions on $PORTABLE_DIR ==="

REQUIRED_FILES=(
  "$PORTABLE_DIR/Run_PixelOS.bat"
  "$PORTABLE_DIR/emulator/emulator.exe"
  "$PORTABLE_DIR/emulator/qemu/windows_x86_64/qemu-system-aarch64.exe"
  "$PORTABLE_DIR/emulator/platform-tools/adb.exe"
  "$PORTABLE_DIR/rom_data/kernel-ranchu"
  "$PORTABLE_DIR/rom_data/ramdisk_stock.img"
  "$PORTABLE_DIR/rom_data/ramdisk_ksu.img"
  "$PORTABLE_DIR/rom_data/system.img"
  "$PORTABLE_DIR/rom_data/vendor.img"
  "$PORTABLE_DIR/rom_data/encryptionkey.img"
  "$PORTABLE_DIR/rom_data/userdata.img"
  "$PORTABLE_DIR/tools/apk/KernelSU.apk"
  "$PORTABLE_DIR/avd/PixelOS17.ini"
  "$PORTABLE_DIR/avd/PixelOS17.avd/config.ini"
)

for f in "${REQUIRED_FILES[@]}"; do
  if [ ! -s "$f" ]; then
    echo "ASSERTION FAILED: Missing or empty required file: $f"
    exit 1
  fi
done

if [ ! -f "$PORTABLE_DIR/emulator/lib64/gles_angle/libEGL.dll" ] && [ ! -f "$PORTABLE_DIR/emulator/lib64/libEGL.dll" ]; then
  echo "ASSERTION FAILED: Missing libEGL.dll"
  exit 1
fi
if [ ! -f "$PORTABLE_DIR/emulator/lib64/gles_angle/libGLESv2.dll" ] && [ ! -f "$PORTABLE_DIR/emulator/lib64/libGLESv2.dll" ]; then
  echo "ASSERTION FAILED: Missing libGLESv2.dll"
  exit 1
fi

for exe in \
  "$PORTABLE_DIR/emulator/emulator.exe" \
  "$PORTABLE_DIR/emulator/qemu/windows_x86_64/qemu-system-aarch64.exe" \
  "$PORTABLE_DIR/emulator/platform-tools/adb.exe"; do
  INFO=$(file -b "$exe")
  echo "Binary check: $(basename "$exe") -> $INFO"
  if ! echo "$INFO" | grep -qiE "PE32\+|x86-64|MS Windows"; then
    echo "ASSERTION FAILED: $exe is not a valid Windows executable"
    exit 1
  fi
done

echo "All portable bundle assertions passed cleanly."
