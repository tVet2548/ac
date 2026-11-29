#!/usr/bin/env bash
set -euo pipefail

ROM_DATA_DIR="${1:?Missing ROM_DATA_DIR}"
KSU_WORKDIR="${2:?Missing KSU_WORKDIR}"
APK_OUT_DIR="${3:?Missing APK_OUT_DIR}"

mkdir -p "$APK_OUT_DIR"
RAMDISK_STOCK="$ROM_DATA_DIR/ramdisk_stock.img"
RAMDISK_KSU="$ROM_DATA_DIR/ramdisk_ksu.img"

if [ ! -f "$RAMDISK_STOCK" ] && [ -f "$ROM_DATA_DIR/ramdisk.img" ]; then
  cp "$ROM_DATA_DIR/ramdisk.img" "$RAMDISK_STOCK"
fi

KMI=$(cat "$KSU_WORKDIR/kmi.txt")
KSUD="$KSU_WORKDIR/ksud"
KSU_KO="$KSU_WORKDIR/kernelsu.ko"

if [ ! -f "$RAMDISK_STOCK" ] || [ ! -x "$KSUD" ] || [ ! -f "$KSU_KO" ]; then
  echo "ERROR: Missing ramdisk_stock.img, executable ksud, or kernelsu.ko"
  exit 1
fi

RAMDISK_MAGIC=$(xxd -p -l 4 "$RAMDISK_STOCK" | tr '[:upper:]' '[:lower:]')
echo "Original ramdisk_stock.img magic: 0x$RAMDISK_MAGIC ($(file -b "$RAMDISK_STOCK"))"

case "$RAMDISK_MAGIC" in
  02214c18*) RAMDISK_COMP="lz4_legacy" ;;
  04224d18*) RAMDISK_COMP="lz4" ;;
  1f8b*)     RAMDISK_COMP="gzip" ;;
  *)
    echo "ERROR: Unsupported ramdisk compression magic: 0x$RAMDISK_MAGIC"
    exit 1
    ;;
esac
echo "Detected ramdisk compression: $RAMDISK_COMP"

MAGISK_API="https://api.github.com/repos/topjohnwu/Magisk/releases/latest"
CURL_AUTH_ARGS=()
if [ -n "${GITHUB_TOKEN:-}" ]; then
  CURL_AUTH_ARGS=(-H "Authorization: Bearer $GITHUB_TOKEN")
fi
MAGISK_APK_URL=$(curl -fsSL "${CURL_AUTH_ARGS[@]}" "$MAGISK_API" | jq -r '.assets[] | select(.name | test("^Magisk-v.*\\.apk$")) | .browser_download_url' | head -n1)
if [ -z "$MAGISK_APK_URL" ] || [ "$MAGISK_APK_URL" = "null" ]; then
  echo "ERROR: Failed to locate Magisk release APK for magiskboot binary."
  exit 1
fi
curl -fL --retry 5 -o "$KSU_WORKDIR/magisk.apk" "$MAGISK_APK_URL"
unzip -p "$KSU_WORKDIR/magisk.apk" "lib/x86_64/libmagiskboot.so" > "$KSU_WORKDIR/magiskboot"
chmod +x "$KSU_WORKDIR/magiskboot"
rm -f "$KSU_WORKDIR/magisk.apk"

INIT_BOOT="$KSU_WORKDIR/init_boot.img"
python3 - "$RAMDISK_STOCK" "$INIT_BOOT" << 'PYEOF'
import struct, sys

ramdisk_path, out_path = sys.argv[1], sys.argv[2]
with open(ramdisk_path, "rb") as f:
    rd = f.read()

hdr = struct.pack(
    "<8sIIII16sI1536sI",
    b"ANDROID!",
    0,
    len(rd),
    0,
    1580,
    b"\x00" * 16,
    4,
    b"\x00" * 1536,
    0,
)
hdr_padded = hdr.ljust(4096, b"\x00")
rd_padded = rd + (b"\x00" * ((4096 - (len(rd) % 4096)) % 4096))

with open(out_path, "wb") as f:
    f.write(hdr_padded)
    f.write(rd_padded)
print(f"Constructed init_boot.img ({len(hdr_padded) + len(rd_padded)} bytes)")
PYEOF

PATCH_OUT="$KSU_WORKDIR/patched_out"
mkdir -p "$PATCH_OUT"

echo "=== Running official tiann/KernelSU ksud boot-patch (KMI: $KMI) ==="
"$KSUD" boot-patch \
  -b "$INIT_BOOT" \
  -m "$KSU_KO" \
  --magiskboot "$KSU_WORKDIR/magiskboot" \
  --kmi "$KMI" \
  -o "$PATCH_OUT"

PATCHED_IMG=$(find "$PATCH_OUT" -maxdepth 1 -type f -name 'kernelsu_patched_*.img' | head -n1)
if [ -z "$PATCHED_IMG" ] || [ ! -f "$PATCHED_IMG" ]; then
  echo "ERROR: ksud boot-patch did not generate a patched image in $PATCH_OUT"
  ls -la "$PATCH_OUT"
  exit 1
fi

UNPACK_DIR="$KSU_WORKDIR/unpack"
mkdir -p "$UNPACK_DIR"
(
  cd "$UNPACK_DIR"
  "$KSU_WORKDIR/magiskboot" unpack "$PATCHED_IMG"
)

if [ ! -f "$UNPACK_DIR/ramdisk.cpio" ]; then
  echo "ERROR: Patched ramdisk.cpio missing after magiskboot unpack!"
  exit 1
fi

CPIO_LIST=$(cpio -t < "$UNPACK_DIR/ramdisk.cpio" 2>/dev/null)
echo "=== Patched ramdisk.cpio contents (filtered) ==="
echo "$CPIO_LIST" | grep -E '^(init|init\.real|kernelsu\.ko)$' || true

for required_entry in "init" "init.real" "kernelsu.ko"; do
  if ! echo "$CPIO_LIST" | grep -qx "$required_entry"; then
    echo "ERROR: Patched ramdisk.cpio is missing mandatory KernelSU entry '$required_entry'!"
    exit 1
  fi
done

case "$RAMDISK_COMP" in
  lz4_legacy) lz4 -l -9 -c "$UNPACK_DIR/ramdisk.cpio" > "$RAMDISK_KSU" ;;
  lz4)        lz4 -9 -c "$UNPACK_DIR/ramdisk.cpio" > "$RAMDISK_KSU" ;;
  gzip)       gzip -9 -c "$UNPACK_DIR/ramdisk.cpio" > "$RAMDISK_KSU" ;;
esac

# Remove transient ramdisk.img so rom_data/ cleanly exposes ramdisk_stock.img and ramdisk_ksu.img
rm -f "$ROM_DATA_DIR/ramdisk.img"

TEST_CPIO="$KSU_WORKDIR/verify_ramdisk.cpio"
case "$RAMDISK_COMP" in
  lz4_legacy|lz4) lz4 -d -c "$RAMDISK_KSU" > "$TEST_CPIO" ;;
  gzip)           gzip -d -c "$RAMDISK_KSU" > "$TEST_CPIO" ;;
esac
VERIFY_LIST=$(cpio -t < "$TEST_CPIO" 2>/dev/null)
for required_entry in "init" "init.real" "kernelsu.ko"; do
  if ! echo "$VERIFY_LIST" | grep -qx "$required_entry"; then
    echo "ERROR: Recompressed ramdisk_ksu.img verification failed for '$required_entry'!"
    exit 1
  fi
done

APK_SRC=$(find "$KSU_WORKDIR" -maxdepth 1 -type f -name 'KernelSU_*.apk' | head -n1)
if [ -z "$APK_SRC" ] || [ ! -f "$APK_SRC" ]; then
  echo "ERROR: KernelSU manager APK missing in $KSU_WORKDIR"
  exit 1
fi
cp "$APK_SRC" "$APK_OUT_DIR/KernelSU.apk"
echo "KernelSU LKM ramdisk_ksu.img and ramdisk_stock.img verified cleanly."
