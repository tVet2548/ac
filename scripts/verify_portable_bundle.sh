#!/usr/bin/env bash
set -euo pipefail

PORTABLE_DIR="${1:?Missing PORTABLE_DIR}"

echo "=== Running strict Portable VM integrity assertions on $PORTABLE_DIR ==="

REQUIRED_FILES=(
  "$PORTABLE_DIR/Start_PixelOS17.bat"
  "$PORTABLE_DIR/platforms/android-27/source.properties"
  "$PORTABLE_DIR/platform-tools/source.properties"
  "$PORTABLE_DIR/rom_data/source.properties"
  "$PORTABLE_DIR/rom_data/build.prop"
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

if [ -e "$PORTABLE_DIR/rom_data/VerifiedBootParams.textproto" ]; then
  echo "ASSERTION FAILED: VerifiedBootParams.textproto must be omitted to bypass AVB dm-verity!"
  exit 1
fi

if ! grep -q "ro.build.version.sdk=27" "$PORTABLE_DIR/rom_data/build.prop"; then
  echo "ASSERTION FAILED: rom_data/build.prop missing ro.build.version.sdk=27"
  exit 1
fi

if ! grep -q "^path\.rel=PixelOS17\.avd$" "$PORTABLE_DIR/avd/PixelOS17.ini"; then
  echo "ASSERTION FAILED: avd/PixelOS17.ini must set path.rel=PixelOS17.avd"
  exit 1
fi

if grep -qE '^[[:space:]]+' "$PORTABLE_DIR/avd/PixelOS17.avd/config.ini"; then
  echo "ASSERTION FAILED: avd/PixelOS17.avd/config.ini contains leading whitespace!"
  exit 1
fi

USERDATA_BYTES=$(stat -c%s "$PORTABLE_DIR/rom_data/userdata.img")
if [ "$USERDATA_BYTES" -gt 2147483648 ]; then
  echo "ASSERTION FAILED: userdata.img exceeds 2GB limit ($USERDATA_BYTES bytes)"
  exit 1
fi

QEMU_AARCH64=$(find "$PORTABLE_DIR/emulator" -type f -name "qemu-system-aarch64.exe" | head -n1 || true)
if [ -z "$QEMU_AARCH64" ] || [ ! -s "$QEMU_AARCH64" ]; then
  echo "ASSERTION FAILED: Missing qemu-system-aarch64.exe under $PORTABLE_DIR/emulator"
  exit 1
fi
echo "Found QEMU ARM64 binary: $QEMU_AARCH64"

QEMU_DIR=$(dirname "$QEMU_AARCH64")
if [ ! -s "$QEMU_DIR/libEGL.dll" ] || [ ! -s "$QEMU_DIR/libGLESv2.dll" ]; then
  echo "ASSERTION FAILED: SwiftShader libEGL.dll / libGLESv2.dll missing in $QEMU_DIR"
  exit 1
fi
echo "Verified SwiftShader DLLs co-located in QEMU dir: $QEMU_DIR"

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
