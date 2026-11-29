#!/usr/bin/env bash
set -euo pipefail

PORTABLE_DIR="${1:?Missing PORTABLE_DIR}"

echo "=== Running strict Portable VM integrity assertions on $PORTABLE_DIR ==="

REQUIRED_FILES=(
  "$PORTABLE_DIR/Run_PixelOS.bat"
  "$PORTABLE_DIR/emulator/emulator.exe"
  "$PORTABLE_DIR/emulator/platform-tools/adb.exe"
  "$PORTABLE_DIR/rom_data/kernel-ranchu"
  "$PORTABLE_DIR/rom_data/ramdisk_stock.img"
  "$PORTABLE_DIR/rom_data/ramdisk_ksu.img"
  "$PORTABLE_DIR/rom_data/system.img"
  "$PORTABLE_DIR/rom_data/vendor.img"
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

QEMU_AARCH64=$(find "$PORTABLE_DIR/emulator" -type f -name "qemu-system-aarch64.exe" | head -n1 || true)
if [ -z "$QEMU_AARCH64" ] || [ ! -s "$QEMU_AARCH64" ]; then
  echo "ASSERTION FAILED: Missing qemu-system-aarch64.exe under $PORTABLE_DIR/emulator"
  exit 1
fi
echo "Found QEMU ARM64 binary: $QEMU_AARCH64"

LIB_EGL=$(find "$PORTABLE_DIR/emulator" -type f -name "libEGL.dll" | head -n1 || true)
LIB_GLES2=$(find "$PORTABLE_DIR/emulator" -type f -name "libGLESv2.dll" | head -n1 || true)
if [ -z "$LIB_EGL" ] || [ ! -s "$LIB_EGL" ]; then
  echo "ASSERTION FAILED: Missing libEGL.dll under $PORTABLE_DIR/emulator"
  exit 1
fi
if [ -z "$LIB_GLES2" ] || [ ! -s "$LIB_GLES2" ]; then
  echo "ASSERTION FAILED: Missing libGLESv2.dll under $PORTABLE_DIR/emulator"
  exit 1
fi
echo "Found ANGLE DLLs: $LIB_EGL | $LIB_GLES2"

for exe in \
  "$PORTABLE_DIR/emulator/emulator.exe" \
  "$QEMU_AARCH64" \
  "$PORTABLE_DIR/emulator/platform-tools/adb.exe"; do
  INFO=$(file -b "$exe")
  echo "Binary check: $(basename "$exe") -> $INFO"
  if ! echo "$INFO" | grep -qiE "PE32\+|x86-64|MS Windows"; then
    echo "ASSERTION FAILED: $exe is not a valid Windows executable"
    exit 1
  fi
done

echo "All portable bundle assertions passed cleanly."
