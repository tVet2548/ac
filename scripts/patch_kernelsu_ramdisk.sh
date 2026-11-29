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

PATCH_OUT="$KSU_WORKDIR/patched_out"
mkdir -p "$PATCH_OUT"

echo "=== Running official tiann/KernelSU ksud boot-patch --ramdisk (KMI: $KMI) ==="
"$KSUD" boot-patch \
  -b "$RAMDISK_STOCK" \
  -m "$KSU_KO" \
  --kmi "$KMI" \
  --ramdisk \
  --out-name "ramdisk_ksu.img" \
  -o "$PATCH_OUT"

PATCHED_RAMDISK="$PATCH_OUT/ramdisk_ksu.img"
if [ ! -s "$PATCHED_RAMDISK" ]; then
  PATCHED_RAMDISK=$(find "$PATCH_OUT" -maxdepth 1 -type f | head -n1 || true)
fi
if [ -z "$PATCHED_RAMDISK" ] || [ ! -s "$PATCHED_RAMDISK" ]; then
  echo "ERROR: ksud boot-patch --ramdisk did not generate ramdisk_ksu.img in $PATCH_OUT"
  ls -la "$PATCH_OUT"
  exit 1
fi

mv "$PATCHED_RAMDISK" "$RAMDISK_KSU"

# Remove transient ramdisk.img so rom_data/ cleanly exposes ramdisk_stock.img and ramdisk_ksu.img
rm -f "$ROM_DATA_DIR/ramdisk.img"

OUT_MAGIC=$(xxd -p -l 4 "$RAMDISK_KSU" | tr '[:upper:]' '[:lower:]')
echo "Patched ramdisk_ksu.img magic: 0x$OUT_MAGIC ($(file -b "$RAMDISK_KSU"))"

TEST_CPIO="$KSU_WORKDIR/verify_ramdisk.cpio"
case "$OUT_MAGIC" in
  02214c18*|04224d18*) lz4 -d -c "$RAMDISK_KSU" > "$TEST_CPIO" ;;
  1f8b*)               gzip -d -c "$RAMDISK_KSU" > "$TEST_CPIO" ;;
  30373037*)           cp "$RAMDISK_KSU" "$TEST_CPIO" ;;
  *)
    echo "ERROR: Unexpected patched ramdisk_ksu.img magic: 0x$OUT_MAGIC"
    exit 1
    ;;
esac

VERIFY_LIST=$(cpio -t < "$TEST_CPIO" 2>/dev/null)
echo "=== Patched ramdisk_ksu.img cpio entries (filtered) ==="
echo "$VERIFY_LIST" | grep -E '^(init|init\.real|kernelsu\.ko)$' || true

for required_entry in "init" "init.real" "kernelsu.ko" "first_stage_ramdisk/fstab.ranchu" "lib/modules/virtio_blk.ko"; do
  if ! echo "$VERIFY_LIST" | grep -qx "$required_entry"; then
    echo "ERROR: Patched ramdisk_ksu.img verification failed for '$required_entry'!"
    exit 1
  fi
done

if cpio -i --to-stdout "first_stage_ramdisk/fstab.ranchu" < "$TEST_CPIO" 2>/dev/null | grep -qE '^[[:space:]]*(product|system_ext)[[:space:]]'; then
  echo "ERROR: Patched ramdisk_ksu.img first_stage_ramdisk/fstab.ranchu still references product/system_ext!"
  exit 1
fi
rm -f "$TEST_CPIO"

APK_SRC=$(find "$KSU_WORKDIR" -maxdepth 1 -type f -name 'KernelSU_*.apk' | head -n1)
if [ -z "$APK_SRC" ] || [ ! -f "$APK_SRC" ]; then
  echo "ERROR: KernelSU manager APK missing in $KSU_WORKDIR"
  exit 1
fi
cp "$APK_SRC" "$APK_OUT_DIR/KernelSU.apk"
echo "KernelSU LKM ramdisk_ksu.img and ramdisk_stock.img verified cleanly."
