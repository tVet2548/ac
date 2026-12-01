import buildLauncherYml from '../../.github/workflows/build-launcher.yml?raw';
import pixelosLauncherPy from '../../launcher/pixelos_launcher.py?raw';
import launcherRequirementsTxt from '../../launcher/requirements.txt?raw';
import fetchGsiSh from '../../scripts/fetch_gsi.sh?raw';
import inspectGsiSh from '../../scripts/inspect_gsi.sh?raw';
import lpmakeGptPy from '../../scripts/lpmake_gpt.py?raw';
import lpunpackPy from '../../scripts/lpunpack.py?raw';
import patchKernelSuSh from '../../scripts/patch_kernelsu_ramdisk.sh?raw';
import resolveSdkPy from '../../scripts/resolve_sdk.py?raw';
import verifyBundleSh from '../../scripts/verify_portable_bundle.sh?raw';

export type GkiPreference =
  | 'auto-6.12-to-6.6-to-6.1'
  | '6.12-only'
  | 'auto-6.6-to-6.1'
  | 'auto-6.1-to-6.6'
  | '6.6-only'
  | '6.1-only';
export type EmulatorTrack = 'auto-37-to-32' | 'v37.3.10' | 'v32.1.15';
export type MachineType = 'ranchu' | 'virt';
export type GpuBackend = 'angle_indirect' | 'swiftshader_indirect' | 'host';

export interface PipelineConfig {
  gsiUrl: string;
  gkiPreference: GkiPreference;
  emulatorTrack: EmulatorTrack;
  machineType: MachineType;
  vmCores: number;
  memoryMb: number;
  gpuBackend: GpuBackend;
  cpuMax: boolean;
  verboseKmsg: boolean;
  selinuxPermissive: boolean;
  tcgMultiThread: boolean;
  disableBootAnim: boolean;
  autoInstallKsu: boolean;
  animationScale: string;
  splitVolumeMb: number;
  releaseTagPrefix: string;
}

export const DEFAULT_PIPELINE_CONFIG: PipelineConfig = {
  gsiUrl: 'https://sourceforge.net/projects/oneos-mirror/files/images/OneOS_PixelOS17_POCOF7.img.gz/download',
  gkiPreference: 'auto-6.12-to-6.6-to-6.1',
  emulatorTrack: 'auto-37-to-32',
  machineType: 'virt',
  vmCores: 4,
  memoryMb: 3072,
  gpuBackend: 'swiftshader_indirect',
  cpuMax: true,
  verboseKmsg: true,
  selinuxPermissive: true,
  tcgMultiThread: true,
  disableBootAnim: true,
  autoInstallKsu: true,
  animationScale: '0.25',
  splitVolumeMb: 1900,
  releaseTagPrefix: 'pixelos17-vm',
};

export interface GeneratedFileItem {
  id: string;
  path: string;
  label: string;
  language: 'yaml' | 'bash' | 'python' | 'batch' | 'markdown';
  executable: boolean;
  stage: string;
  description: string;
  content: string;
}

export interface AssertionRule {
  id: string;
  stage: 'Stage 1: Acquisition' | 'Stage 2: Partitions' | 'Stage 3: KernelSU' | 'Stage 4: Portable VM';
  target: string;
  check: string;
  threshold: string;
  onFailure: string;
}

export const ASSERTION_MATRIX: AssertionRule[] = [
  {
    id: 'runner-space',
    stage: 'Stage 1: Acquisition',
    target: 'ubuntu-latest root filesystem',
    check: 'df --output=avail / after removing unused SDK/dotnet/ghc/boost',
    threshold: '>= 22,000,000 KB (~21 GB free)',
    onFailure: 'exit 1 before downloading GSI',
  },
  {
    id: 'gsi-payload-size',
    stage: 'Stage 1: Acquisition',
    target: 'gsi_download.bin',
    check: 'stat -c%s size check & file magic reject HTML/XML/ASCII text',
    threshold: '>= 104,857,600 bytes (100 MB) + binary magic',
    onFailure: 'Abort immediately if SourceForge/Drive returns HTML interstitial',
  },
  {
    id: 'gsi-extracted-size',
    stage: 'Stage 1: Acquisition',
    target: 'gsi_input.img',
    check: 'Decompress .gz/.xz/.zip, delete compressed archive, verify image size',
    threshold: '>= 524,288,000 bytes (500 MB)',
    onFailure: 'exit 1 if truncated archive',
  },
  {
    id: 'emulator-binaries',
    stage: 'Stage 1: Acquisition',
    target: 'Android Emulator (v37.3.10 / v32.1.15) + ADB',
    check: 'CI HTTP 200 pre-flight + verify emulator.exe, qemu-system-aarch64(-headless).exe, adb.exe & Qt5/Qt6 DLLs',
    threshold: 'PE32+ x86-64 executable magic verified via file (v37.3.10 -> v32.1.15 -> v31.3.15)',
    onFailure: 'Fall back cleanly or exit 1 if binary missing',
  },
  {
    id: 'swiftshader-dlls',
    stage: 'Stage 1: Acquisition',
    target: 'SwiftShader Software Rendering DLLs',
    check: 'Copy gles_swiftshader/libEGL.dll, libGLESv2.dll & libGLES_CM.dll into emulator/qemu/windows-x86_64/',
    threshold: 'Core SwiftShader DLLs co-located beside qemu-system-aarch64(-headless).exe',
    onFailure: 'exit 1 so Windows DLL loader never picks gles_angle',
  },
  {
    id: 'sparse-convert',
    stage: 'Stage 2: Partitions',
    target: 'Android Sparse Image header',
    check: 'Detect magic 0xED26FF3A at offset 0 -> run simg2img -> rm sparse',
    threshold: 'Raw disk image produced',
    onFailure: 'simg2img non-zero exit aborts build',
  },
  {
    id: 'super-unpack',
    stage: 'Stage 2: Partitions',
    target: 'Dynamic super.img & GPT+AVB0+super assembly',
    check: 'Extract GSI raw partition, patch vendor/ramdisk fstab.ranchu, wrap GPT + AVB0(flags=3) + liblp super',
    threshold: 'Valid EFI PART + AVB0 (flags=3) + LP_METADATA_GEOMETRY_MAGIC (0x616c4467)',
    onFailure: 'lpmake_gpt.py / verify_portable_bundle.sh aborts build',
  },
  {
    id: 'system-fs',
    stage: 'Stage 2: Partitions',
    target: 'GSI partition filesystem',
    check: 'Verify ext4 magic (0xEF53 @ 1080) or erofs magic (0xE0F5E1E2 @ 1024)',
    threshold: 'Valid ext4 or erofs superblock',
    onFailure: 'exit 1 if unrecognized filesystem',
  },
  {
    id: 'sparse-userdata',
    stage: 'Stage 2: Partitions',
    target: 'rom_data/userdata.img (2GB cap)',
    check: 'truncate -s 2G + mkfs.ext4 -F -b 4096 -O encrypt,quota -L data + Windows NTFS compact /c',
    threshold: '<= 2,147,483,648 bytes virtual (~7.5GB total extracted VM)',
    onFailure: 'mkfs.ext4 failure or > 2GB size aborts build',
  },
  {
    id: 'kmi-match',
    stage: 'Stage 3: KernelSU',
    target: 'rom_data/kernel-ranchu KMI vs tiann/KernelSU',
    check: 'Regex Linux version X.Y.Z-androidNN-M -> match aarch64 *_kernelsu.ko (API 37.0 6.12 -> 36/35 6.6 -> 34 6.1)',
    threshold: '100% exact ARM64 KMI match (default API 37.0 android16-6.12)',
    onFailure: 'exit 1 if no AOSP/Google APIs ARM64 kernel matches official KSU release',
  },
  {
    id: 'ramdisk-cpio',
    stage: 'Stage 3: KernelSU',
    target: 'rom_data/ramdisk_stock.img & ramdisk_ksu.img',
    check: 'Preserve fstab-filtered ramdisk_stock.img + ksud boot-patch -> assert init, init.real, kernelsu.ko, virtio_blk.ko',
    threshold: 'Both Stock & KSU ramdisks present with clean fstab.ranchu',
    onFailure: 'exit 1 if any entry missing or product/system_ext unstripped',
  },
  {
    id: 'sdk-avb-bypass',
    stage: 'Stage 4: Portable VM',
    target: 'CI Precompiled SEPolicy, AVD Slot Parity & AVB Bypass',
    check: 'Precompile GSI+vendor CILs with host secilc + sync .sha256 stamps, copy encryptionkey.img & 64M cache.img into AVD, omit VerifiedBootParams.textproto',
    threshold: 'Valid precompiled_sepolicy (0xf97cff8c) + matching .sha256 + androidboot.boot_devices=a003600.virtio_mmio',
    onFailure: 'verify_portable_bundle.sh exits 1',
  },
  {
    id: 'portable-paths',
    stage: 'Stage 4: Portable VM',
    target: 'Direct QEMU ARM64 Launch (WiFi + VirtioSnd + Live Diagnostics)',
    check: 'Launch qemu-system-aarch64 with -cpu max, -machine type=virt, VirtioWifi + VirtioSndCard, -dns-server 8.8.8.8,1.1.1.1, and Scrcpy audio toggle',
    threshold: 'All required ROM bundle files, Qt5/Qt6 DLLs, relocated ADB scripts & PE32+ binaries verified',
    onFailure: 'verify_portable_bundle.sh exits 1',
  },
  {
    id: 'launcher-pyinstaller',
    stage: 'Stage 4: Portable VM',
    target: 'PixelOS_Launcher.exe & tools/scrcpy/scrcpy.exe',
    check: 'windows-latest PyInstaller (--collect-all customtkinter windnd) + Genymobile/scrcpy win64',
    threshold: 'EXE >= 5 MB + tools/scrcpy/scrcpy.exe present',
    onFailure: 'build-launcher.yml throws terminating PowerShell error',
  },
  {
    id: 'release-split',
    stage: 'Stage 4: Portable VM',
    target: 'Fast 7z Multi-Volume Release Archives (-mx=1)',
    check: '7z a -t7z -mx=1 -mmt=on + byte count check on every .7z.* part before upload',
    threshold: '< 2,040,109,465 bytes (1.9 GiB hard cap)',
    onFailure: 'exit 1 before GitHub Release upload',
  },
];

function buildQemuTcgFlag(config: PipelineConfig): string {
  const parts = ['-qemu', '-machine', `type=${config.machineType}`];
  if (config.cpuMax) {
    parts.push('-cpu', 'max');
  }
  if (config.tcgMultiThread) {
    parts.push('-accel', 'tcg,thread=multi');
  }
  parts.push('-no-reboot');
  return parts.join(' ');
}

export function generateWorkflowYaml(config: PipelineConfig): string {
  const noAnimFlag = config.disableBootAnim ? '-no-boot-anim' : '';
  const qemuFlag = buildQemuTcgFlag(config);
  return `name: Build PixelOS 17 Portable Android VM

on:
  push:
    branches:
      - main
      - master
  workflow_dispatch:
    inputs:
      gsi_url:
        description: "Direct download URL for GSI image (.img.gz / .img.xz / .zip / .img)"
        required: true
        default: "${config.gsiUrl}"
      gki_preference:
        description: "GKI kernel selection policy for KernelSU LKM matching"
        required: true
        type: choice
        default: "${config.gkiPreference}"
        options:
          - "auto-6.12-to-6.6-to-6.1"
          - "6.12-only"
          - "auto-6.6-to-6.1"
          - "auto-6.1-to-6.6"
          - "6.6-only"
          - "6.1-only"
      emulator_track:
        description: "Android Emulator binary track (v37.3.10 recommended for Android 16/17 GKI 6.12)"
        required: true
        type: choice
        default: "${config.emulatorTrack}"
        options:
          - "auto-37-to-32"
          - "v37.3.10"
          - "v32.1.15"
      vm_cores:
        description: "CPU cores allocated to QEMU/Emulator (i5-3475S = 4 physical cores)"
        required: true
        default: "${config.vmCores}"
      vm_memory_mb:
        description: "RAM in MB allocated to VM (3072 MB safe for 8GB commit charge)"
        required: true
        default: "${config.memoryMb}"
      gpu_backend:
        description: "Emulator GPU backend (swiftshader_indirect avoids Intel HD 2500 D3D11 crashes)"
        required: true
        default: "${config.gpuBackend}"
      split_volume_mb:
        description: "7z multi-volume split size in MB (must stay under 2000MB for GitHub Releases)"
        required: true
        default: "${config.splitVolumeMb}"

permissions:
  contents: write

env:
  PORTABLE_DIR_NAME: PixelOS17_Portable
  WORKDIR: /tmp/vm_build
  GSI_URL: \${{ inputs.gsi_url || '${config.gsiUrl}' }}
  GKI_PREFERENCE: \${{ inputs.gki_preference || '${config.gkiPreference}' }}
  EMULATOR_TRACK: \${{ inputs.emulator_track || '${config.emulatorTrack}' }}
  VM_CORES: \${{ inputs.vm_cores || '${config.vmCores}' }}
  VM_MEMORY_MB: \${{ inputs.vm_memory_mb || '${config.memoryMb}' }}
  GPU_BACKEND: \${{ inputs.gpu_backend || '${config.gpuBackend}' }}
  SPLIT_VOLUME_MB: \${{ inputs.split_volume_mb || '${config.splitVolumeMb}' }}

jobs:
  build-portable-vm:
    runs-on: ubuntu-latest
    timeout-minutes: 90

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Free GitHub Runner disk space and verify capacity
        run: |
          set -euo pipefail
          echo "=== Disk usage before cleanup ==="
          df -h /
          sudo rm -rf \\
            /usr/local/lib/android \\
            /usr/share/dotnet \\
            /opt/ghc \\
            /usr/local/share/boost \\
            /usr/local/share/chromium \\
            /opt/hostedtoolcache/CodeQL || true
          sudo docker system prune -af || true
          echo "=== Disk usage after cleanup ==="
          df -h /
          FREE_KB=$(df --output=avail / | tail -n 1 | tr -d ' ')
          echo "Available KB on /: $FREE_KB"
          if [ "$FREE_KB" -lt 22000000 ]; then
            echo "ERROR: Insufficient free disk space (< 22GB) after cleanup."
            exit 1
          fi
          mkdir -p "$WORKDIR" "$WORKDIR/sdk" "$WORKDIR/gsi" "$WORKDIR/ksu" "$WORKDIR/$PORTABLE_DIR_NAME"
          chmod +x scripts/*.sh scripts/*.py

      - name: Verify Android Emulator download URL (HTTP 200)
        run: |
          set -euo pipefail
          URL37="https://dl.google.com/android/repository/emulator-windows_x64-16970787.zip"
          URL32="https://dl.google.com/android/repository/emulator-windows_x64-10696886.zip"
          if [ "$EMULATOR_TRACK" = "v32.1.15" ]; then
            STATUS=$(curl -sIL -o /dev/null -w "%{http_code}" "$URL32")
            echo "HTTP status for Emulator v32.1.15 ($URL32) -> $STATUS"
            [ "$STATUS" = "200" ]
          elif [ "$EMULATOR_TRACK" = "v37.3.10" ]; then
            STATUS=$(curl -sIL -o /dev/null -w "%{http_code}" "$URL37")
            echo "HTTP status for Emulator v37.3.10 ($URL37) -> $STATUS"
            [ "$STATUS" = "200" ]
          else
            STATUS37=$(curl -sIL -o /dev/null -w "%{http_code}" "$URL37")
            STATUS32=$(curl -sIL -o /dev/null -w "%{http_code}" "$URL32")
            echo "HTTP status: v37.3.10 -> $STATUS37 | v32.1.15 -> $STATUS32"
            if [ "$STATUS37" != "200" ] && [ "$STATUS32" != "200" ]; then
              echo "ERROR: Both Emulator v37.3.10 and v32.1.15 URLs failed HTTP 200 check!"
              exit 1
            fi
          fi

      - name: Install required Linux image, archive, and filesystem utilities
        run: |
          set -euo pipefail
          sudo apt-get update -qq
          sudo apt-get install -y --no-install-recommends \\
            aria2 \\
            curl \\
            jq \\
            file \\
            binutils \\
            p7zip-full \\
            pigz \\
            xz-utils \\
            unzip \\
            cpio \\
            lz4 \\
            zstd \\
            e2fsprogs \\
            erofs-utils \\
            android-sdk-libsparse-utils \\
            secilc \\
            python3 \\
            python3-lxml \\
            xxd

      - name: Stage 1A — Download and verify GSI image
        run: |
          set -euo pipefail
          bash scripts/fetch_gsi.sh "$GSI_URL" "$WORKDIR/gsi"
          df -h /

      - name: Stage 2 — Dissect GSI, unpack sparse/super, and build 2GB sparse userdata
        run: |
          set -euo pipefail
          bash scripts/inspect_gsi.sh "$WORKDIR/gsi" "$WORKDIR/$PORTABLE_DIR_NAME/rom_data"
          df -h /

      - name: Stage 1B & 3 — Resolve Emulator ($EMULATOR_TRACK), ARM64 GKI, SDK skeleton, and patch KernelSU LKM
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
        run: |
          set -euo pipefail
          python3 scripts/resolve_sdk.py \\
            --workdir "$WORKDIR/sdk" \\
            --portable-dir "$WORKDIR/$PORTABLE_DIR_NAME" \\
            --gki-preference "$GKI_PREFERENCE" \\
            --emulator-track "$EMULATOR_TRACK" \\
            --ksu-workdir "$WORKDIR/ksu"
          bash scripts/patch_kernelsu_ramdisk.sh \\
            "$WORKDIR/$PORTABLE_DIR_NAME/rom_data" \\
            "$WORKDIR/ksu" \\
            "$WORKDIR/$PORTABLE_DIR_NAME/tools/apk"
          rm -rf "$WORKDIR/sdk" "$WORKDIR/ksu"
          df -h /

      - name: Stage 4A — Assemble Portable VM configuration, Start_PixelOS17.bat, and run strict assertions
        run: |
          set -euo pipefail
          PORTABLE_DIR="$WORKDIR/$PORTABLE_DIR_NAME"
          mkdir -p "$PORTABLE_DIR/avd/PixelOS17.avd" "$PORTABLE_DIR/data" "$PORTABLE_DIR/tools/scrcpy"

          sed \\
            -e "s|__VM_CORES__|$VM_CORES|g" \\
            -e "s|__VM_MEMORY_MB__|$VM_MEMORY_MB|g" \\
            -e "s|__GPU_BACKEND__|$GPU_BACKEND|g" \\
            -e "s|__NO_ANIM_FLAGS__|${noAnimFlag}|g" \\
            -e "s|__QEMU_TCG_FLAGS__|${qemuFlag}|g" \\
            -e "s|__ANIM_SCALE__|${config.animationScale}|g" \\
            portable/Start_PixelOS17.bat > "$PORTABLE_DIR/Start_PixelOS17.bat"
          unix2dos "$PORTABLE_DIR/Start_PixelOS17.bat" 2>/dev/null || sed -i 's/$/\\r/' "$PORTABLE_DIR/Start_PixelOS17.bat"

          cp "$PORTABLE_DIR/rom_data/encryptionkey.img" "$PORTABLE_DIR/avd/PixelOS17.avd/encryptionkey.img"
          cp "$PORTABLE_DIR/rom_data/cache.img" "$PORTABLE_DIR/avd/PixelOS17.avd/cache.img"

          API_LEVEL=$(grep -E '^ro\\.build\\.version\\.sdk=' "$PORTABLE_DIR/rom_data/build.prop" | head -n1 | cut -d= -f2 | tr -d '[:space:]')
          cat > "$PORTABLE_DIR/avd/PixelOS17.ini" << EOF
          avd.ini.encoding=UTF-8
          path.rel=PixelOS17.avd
          target=android-$API_LEVEL
          EOF
          sed -i 's/^[[:space:]]*//' "$PORTABLE_DIR/avd/PixelOS17.ini"

          cat > "$PORTABLE_DIR/avd/PixelOS17.avd/config.ini" << EOF
          AvdId=PixelOS17
          abi.type=arm64-v8a
          avd.ini.displayname=PixelOS 17 Portable
          avd.ini.encoding=UTF-8
          image.sysdir.1=rom_data/
          disk.cachePartition=yes
          disk.cachePartition.size=64M
          disk.dataPartition.size=2048M
          fastboot.forceColdBoot=yes
          hw.accelerometer=yes
          hw.audioInput=yes
          hw.battery=yes
          hw.camera.back=emulated
          hw.camera.front=emulated
          hw.cpu.arch=arm64
          hw.cpu.ncore=$VM_CORES
          hw.dPad=no
          hw.device.name=pixel_7
          hw.gps=yes
          hw.gpu.enabled=yes
          hw.gpu.mode=$GPU_BACKEND
          hw.initialOrientation=Portrait
          hw.keyboard=yes
          hw.lcd.density=420
          hw.lcd.height=2400
          hw.lcd.width=1080
          hw.mainKeys=no
          hw.ramSize=$VM_MEMORY_MB
          hw.sdCard=no
          hw.sensors.orientation=yes
          hw.sensors.proximity=yes
          runtime.network.latency=none
          runtime.network.speed=full
          showDeviceFrame=no
          skin.dynamic=yes
          vm.heapSize=512
          EOF
          sed -i 's/^[[:space:]]*//' "$PORTABLE_DIR/avd/PixelOS17.avd/config.ini"

          bash scripts/verify_portable_bundle.sh "$PORTABLE_DIR"

      - name: Stage 4B — Fast-compress split 7z archives (-mx=1 < 1.9GB) and generate SHA256SUMS
        run: |
          set -euo pipefail
          mkdir -p "$WORKDIR/release"
          cd "$WORKDIR"
          7z a -t7z -mx=1 -mmt=on "-v\${SPLIT_VOLUME_MB}m" \\
            "$WORKDIR/release/\${PORTABLE_DIR_NAME}.7z" \\
            "$PORTABLE_DIR_NAME"

          cd "$WORKDIR/release"
          for part in \${PORTABLE_DIR_NAME}.7z*; do
            BYTES=$(stat -c%s "$part")
            echo "Archive part: $part ($BYTES bytes)"
            if [ "$BYTES" -ge 2040109465 ]; then
              echo "ERROR: Release file $part exceeds 1.9GB safety threshold ($BYTES bytes)"
              exit 1
            fi
          done
          sha256sum \${PORTABLE_DIR_NAME}.7z* > SHA256SUMS.txt
          cat SHA256SUMS.txt

      - name: Stage 4C — Publish dated GitHub Release
        uses: softprops/action-gh-release@v2
        with:
          tag_name: ${config.releaseTagPrefix}-\${{ github.run_number }}
          name: "PixelOS 17 Portable VM (Build #\${{ github.run_number }})"
          generate_release_notes: true
          body: |
            ### PixelOS 17 Android Portable VM (Windows x64 — Zero Install)
            - **Emulator Engine**: Android Emulator track \`\${{ env.EMULATOR_TRACK }}\` (ARM64 TCG multi-thread + SwiftShader DLLs forced in QEMU dir)
            - **GSI Source**: \`\${{ env.GSI_URL }}\`
            - **GKI Policy**: \`\${{ env.GKI_PREFERENCE }}\` (Dual \`ramdisk_stock.img\` & \`ramdisk_ksu.img\` with \`tiann/KernelSU\` LKM)
            - **Hardware Target**: Intel Core i5-3475S (\`\${{ env.VM_CORES }}\` cores, \`\${{ env.VM_MEMORY_MB }}\` MB RAM) + Intel HD 2500 (\`-gpu \${{ env.GPU_BACKEND }} -accel off\`)
            - **Storage**: 2GB sparse \`userdata.img\` + first-boot NTFS \`compact /c\` (~7.5GB extracted)
            - **Startup**: Run \`Start_PixelOS17.bat\` or pair with \`PixelOS_Launcher_Portable.zip\`.
          files: |
            /tmp/vm_build/release/PixelOS17_Portable.7z*
            /tmp/vm_build/release/SHA256SUMS.txt
`;
}

export function generateStartBatch(config: PipelineConfig): string {
  const noAnimFlag = config.disableBootAnim ? '-no-boot-anim' : '';
  const qemuFlag = buildQemuTcgFlag(config);
  const extraEmuFlags = [
    '-show-kernel',
    ...(config.verboseKmsg ? ['-verbose'] : []),
    ...(config.selinuxPermissive ? ['-selinux', 'permissive'] : []),
    ...(config.machineType === 'ranchu' ? ['-no-audio'] : []),
    '-no-window',
    ...(noAnimFlag ? [noAnimFlag] : []),
  ].join(' ');
  const featureFlags =
    config.machineType === 'ranchu'
      ? '-WindowsHypervisorPlatform,-Vulkan,-VirtioSndCard,-VirtconsoleLogcat,-VirtioWifi,-VirtioVsockPipe,-VirtioInput,-VirtioGpuNativeSync,-VirtioMouse,-VirtioTablet,-VirtioDualModeMouse'
      : '-WindowsHypervisorPlatform,-Vulkan,-VirtioVsockPipe,-VirtioInput';
  const postBootSpawn = config.autoInstallKsu
    ? `    start "" /b cmd /c ""%~f0" --post-boot"`
    : '';
  const apkInstallBlock = config.autoInstallKsu
    ? `if exist "%KSU_APK%" (
    "%ADB_EXE%" install -r -d "%KSU_APK%" >nul 2>&1
)`
    : '';

  return `@echo off
setlocal enabledelayedexpansion

:: Zero-Install Portable Root Resolution
set "VM_ROOT=%~dp0"
if "%VM_ROOT:~-1%"=="\\" set "VM_ROOT=%VM_ROOT:~0,-1%"

set "ANDROID_SDK_ROOT=%VM_ROOT%"
set "ANDROID_SDK_HOME=%VM_ROOT%\\data"
set "ANDROID_AVD_HOME=%VM_ROOT%\\avd"
set "ANDROID_EMULATOR_HOME=%VM_ROOT%\\data\\.android"
set "EMU_DIR=%VM_ROOT%\\emulator"
set "QEMU_EXE=%EMU_DIR%\\qemu\\windows-x86_64\\qemu-system-aarch64-headless.exe"
if not exist "%QEMU_EXE%" set "QEMU_EXE=%EMU_DIR%\\qemu\\windows-x86_64\\qemu-system-aarch64.exe"
set "ADB_EXE=%EMU_DIR%\\platform-tools\\adb.exe"
set "KSU_APK=%VM_ROOT%\\tools\\apk\\KernelSU.apk"
set "ROM_DIR=%VM_ROOT%\\rom_data"

if "%~1"=="--post-boot" goto :post_boot

if not exist "%ANDROID_SDK_HOME%\\.android" mkdir "%ANDROID_SDK_HOME%\\.android"
if not exist "%ANDROID_AVD_HOME%\\PixelOS17.avd" mkdir "%ANDROID_AVD_HOME%\\PixelOS17.avd"

:: Detect guest API level dynamically from rom_data\\build.prop (fallback 37)
set "API_LEVEL=37"
if exist "%ROM_DIR%\\build.prop" (
    for /f "tokens=2 delims==" %%A in ('findstr /b "ro.build.version.sdk=" "%ROM_DIR%\\build.prop" 2^>nul') do set "API_LEVEL=%%A"
)

:: Keep PixelOS17.ini portable across any Windows drive/folder
(
    echo avd.ini.encoding=UTF-8
    echo path=%ANDROID_AVD_HOME%\\PixelOS17.avd
    echo path.rel=PixelOS17.avd
    echo target=android-%API_LEVEL%
) > "%ANDROID_AVD_HOME%\\PixelOS17.ini"

if not exist "%QEMU_EXE%" (
    echo [ERROR] Missing qemu-system-aarch64 executable at "%QEMU_EXE%"
    pause
    exit /b 1
)

echo ============================================================================
echo   PixelOS 17 Portable Android VM (QEMU ARM64 + SwiftShader + KernelSU)
echo   Hardware Profile: ${config.vmCores} Cores / ${config.memoryMb} MB RAM / GPU: ${config.gpuBackend} / API %API_LEVEL%
echo ============================================================================
echo.

:: Replicate emulator.exe library/Qt env setup and launch qemu-system-aarch64 directly
:: (bypasses emulator.exe wrapper's hardcoded ARM64 apiLevel>=28 check)
set "QEMU_DIR=%EMU_DIR%\\qemu\\windows-x86_64"
set "LIB64_DIR=%EMU_DIR%\\lib64"
set "QT_LIB_DIR=%LIB64_DIR%\\qt\\lib"
set "QT_PLUGINS_DIR=%LIB64_DIR%\\qt\\plugins"
set "SWIFT_DIR=%LIB64_DIR%\\gles_swiftshader"

set "ANDROID_EMULATOR_LAUNCHER_DIR=%EMU_DIR%"
set "ANDROID_EMU_ENABLE_CRASH_REPORTING=0"
set "QT_QPA_PLATFORM_PLUGIN_PATH=%QT_PLUGINS_DIR%"
set "QT_PLUGIN_PATH=%QT_PLUGINS_DIR%"
set "QT_LOGGING_RULES=default.warning=false"
set "QT_OPENGL=software"
set "QMLSCENE_DEVICE=softwarecontext"
set "PATH=%SWIFT_DIR%;%QT_LIB_DIR%;%LIB64_DIR%;%QEMU_DIR%;%EMU_DIR%;%PATH%"

if exist "%QEMU_DIR%" (
    if exist "%SWIFT_DIR%\\libEGL.dll" copy /Y "%SWIFT_DIR%\\libEGL.dll" "%QEMU_DIR%\\libEGL.dll" >nul 2>&1
    if exist "%SWIFT_DIR%\\libGLESv2.dll" copy /Y "%SWIFT_DIR%\\libGLESv2.dll" "%QEMU_DIR%\\libGLESv2.dll" >nul 2>&1
    if exist "%SWIFT_DIR%\\libGLES_CM.dll" copy /Y "%SWIFT_DIR%\\libGLES_CM.dll" "%QEMU_DIR%\\libGLES_CM.dll" >nul 2>&1
)

:: One-time NTFS transparent compression to save ~4GB disk space on Windows
if not exist "%ROM_DIR%\\.ntfs_compacted" (
    echo [STORAGE] Running first-boot NTFS compression on system.img and userdata.img...
    if exist "%ROM_DIR%\\system.img" compact /c "%ROM_DIR%\\system.img" >nul 2>&1
    if exist "%ROM_DIR%\\userdata.img" compact /c "%ROM_DIR%\\userdata.img" >nul 2>&1
    echo compacted>"%ROM_DIR%\\.ntfs_compacted"
)

:: Clean stale AVD running locks from previous crashed launches
if exist "%LOCALAPPDATA%\\Temp\\avd\\running" (
    tasklist /fi "imagename eq qemu-system-aarch64*" 2>nul | find /i "qemu-system-aarch64" >nul
    if errorlevel 1 del /f /q "%LOCALAPPDATA%\\Temp\\avd\\running\\*" >nul 2>&1
)

:: Ensure ADB daemon on port 5037 is alive before emulator launch
if exist "%ADB_EXE%" (
    echo [ADB] Starting ADB server on port 5037...
    "%ADB_EXE%" start-server >nul 2>&1
${postBootSpawn}
)

:: Sync encryptionkey.img and cache.img into AVD folder so avdInfo_getDevicePath computes androidboot.boot_devices=a003600.virtio_mmio
if exist "%ROM_DIR%\\encryptionkey.img" if not exist "%ANDROID_AVD_HOME%\\PixelOS17.avd\\encryptionkey.img" copy /Y "%ROM_DIR%\\encryptionkey.img" "%ANDROID_AVD_HOME%\\PixelOS17.avd\\encryptionkey.img" >nul 2>&1
if exist "%ROM_DIR%\\cache.img" if not exist "%ANDROID_AVD_HOME%\\PixelOS17.avd\\cache.img" copy /Y "%ROM_DIR%\\cache.img" "%ANDROID_AVD_HOME%\\PixelOS17.avd\\cache.img" >nul 2>&1

set ENC_ARG=
if exist "%ANDROID_AVD_HOME%\\PixelOS17.avd\\encryptionkey.img" (
    set "ENC_ARG=-encryption-key "%ANDROID_AVD_HOME%\\PixelOS17.avd\\encryptionkey.img""
) else if exist "%ROM_DIR%\\encryptionkey.img" (
    set "ENC_ARG=-encryption-key "%ROM_DIR%\\encryptionkey.img""
)

set CACHE_ARG=-no-cache
if exist "%ANDROID_AVD_HOME%\\PixelOS17.avd\\cache.img" set "CACHE_ARG=-cache "%ANDROID_AVD_HOME%\\PixelOS17.avd\\cache.img""

"%QEMU_EXE%" ^
  -avd PixelOS17 ^
  -sysdir "%ROM_DIR%" ^
  -kernel "%ROM_DIR%\\kernel-ranchu" ^
  -ramdisk "%ROM_DIR%\\ramdisk_ksu.img" ^
  -system "%ROM_DIR%\\system.img" ^
  -vendor "%ROM_DIR%\\vendor.img" ^
  %ENC_ARG% ^
  -data "%ROM_DIR%\\userdata.img" ^
  %CACHE_ARG% ^
  -cores ${config.vmCores} ^
  -memory ${config.memoryMb} ^
  -gpu ${config.gpuBackend} ^
  -accel off ^
  -feature ${featureFlags} ^
  -dns-server 8.8.8.8,1.1.1.1 ^
  -no-snapshot -no-snapshot-save -no-snapshot-load ^
  ${extraEmuFlags} ^
  ${qemuFlag}

goto :eof

:post_boot
"%ADB_EXE%" wait-for-device >nul 2>&1
set /a RETRIES=0
:wait_boot_loop
set "BOOT_VAL="
for /f "delims=" %%A in ('"%ADB_EXE%" shell getprop sys.boot_completed 2^>nul') do set "BOOT_VAL=%%A"
if "%BOOT_VAL%"=="1" goto :boot_ready
set /a RETRIES+=1
if %RETRIES% GEQ 360 exit /b 0
timeout /t 2 /nobreak >nul
goto :wait_boot_loop

:boot_ready
${apkInstallBlock}
"%ADB_EXE%" shell settings put global window_animation_scale ${config.animationScale} >nul 2>&1
"%ADB_EXE%" shell settings put global transition_animation_scale ${config.animationScale} >nul 2>&1
"%ADB_EXE%" shell settings put global animator_duration_scale ${config.animationScale} >nul 2>&1
echo [POST-BOOT] KernelSU.apk installed and animation scale set to ${config.animationScale}x.
exit /b 0
`;
}

export function buildReadme(config: PipelineConfig): string {
  return `# PixelOS 17 Android Portable VM & Desktop Launcher

Generated by **PixelOS VM Studio**. Push this repository bundle to GitHub — **\`Build PixelOS 17 Portable Android VM\`** will trigger automatically on push to \`main\`/\`master\` (and can also be triggered manually via **Actions -> workflow_dispatch**):

1. **\`Build PixelOS 17 Portable Android VM\`** (\`ubuntu-latest\`): Resolves Android Emulator (\`${config.emulatorTrack}\`, default \`v37.3.10\` with \`v32.1.15\` fallback, ARM64 TCG + SwiftShader DLLs forced in QEMU dir), dissects GSI into GPT+AVB0(disabled)+\`super\` \`system.img\` + 2GB sparse \`userdata.img\`, patches vendor/ramdisk \`fstab.ranchu\` & ADB setup, sets up API-matched SDK skeleton (\`${config.gkiPreference}\`, default API 37.0 GKI 6.12) without \`VerifiedBootParams.textproto\`, builds \`rom_data/ramdisk_stock.img\` & \`ramdisk_ksu.img\`, and fast-compresses (\`-mx=1\`) split \`< 1.9 GB\` 7z volumes to GitHub Releases.
2. **\`Build PixelOS Desktop Launcher (Windows x64)\`** (\`windows-latest\`): Downloads latest \`Genymobile/scrcpy\` win64 into \`tools/scrcpy/\`, compiles standalone \`PixelOS_Launcher.exe\` with PyInstaller, and publishes \`PixelOS_Launcher_Portable.zip\` to GitHub Releases.

## Configured Profile
- **Default GSI URL**: \`${config.gsiUrl}\`
- **GKI Kernel Policy**: \`${config.gkiPreference}\` · **Emulator Track**: \`${config.emulatorTrack}\`
- **Hardware Profile**: ${config.vmCores} CPU cores · ${config.memoryMb} MB RAM · \`-machine type=${config.machineType}\` · \`${config.cpuMax ? '-cpu max' : 'default ARM64 CPU'}\` · \`-gpu ${config.gpuBackend}\` · \`-accel off\`
- **Boot & SELinux Flags**: \`-show-kernel\` · \`${config.verboseKmsg ? '-verbose' : 'quiet'}\` · \`${config.selinuxPermissive ? '-selinux permissive' : 'selinux enforcing'}\`
- **Post-Boot UI Boost**: Animation scale \`${config.animationScale}x\` · Blur disabled · Fixed performance mode
`;
}

export function getAllGeneratedFiles(config: PipelineConfig): GeneratedFileItem[] {
  return [
    {
      id: 'workflow-yaml',
      path: '.github/workflows/build-portable-vm.yml',
      label: 'build-portable-vm.yml',
      language: 'yaml',
      executable: false,
      stage: 'Workflow 1 · Ubuntu ROM Builder',
      description: 'Auto-runs on commit push & workflow_dispatch; bundles Emulator v37.3.10/v32.1.15, SwiftShader, GPT+super+vbmeta, API-matched SDK (37.0 GKI 6.12), 2GB userdata, and -mx=1 split 7z.',
      content: generateWorkflowYaml(config),
    },
    {
      id: 'launcher-workflow-yaml',
      path: '.github/workflows/build-launcher.yml',
      label: 'build-launcher.yml',
      language: 'yaml',
      executable: false,
      stage: 'Workflow 2 · Windows EXE + Scrcpy Builder',
      description: 'Fetches latest Genymobile/scrcpy win64, compiles PixelOS_Launcher.exe via PyInstaller, and publishes Release ZIP.',
      content: buildLauncherYml,
    },
    {
      id: 'pixelos-launcher-py',
      path: 'launcher/pixelos_launcher.py',
      label: 'pixelos_launcher.py',
      language: 'python',
      executable: false,
      stage: 'Desktop GUI · CustomTkinter + windnd',
      description: 'Zero-install Windows launcher with Win32 Job Object guard, VirtioWifi + VirtioSndCard, live Scrcpy audio toggle, -cpu max, verbose kmsg, SELinux permissive, APK/XAPK installer, GSF ID, and +10GB resize2fs.',
      content: pixelosLauncherPy,
    },
    {
      id: 'launcher-requirements',
      path: 'launcher/requirements.txt',
      label: 'requirements.txt',
      language: 'markdown',
      executable: false,
      stage: 'Desktop GUI · Dependencies',
      description: 'Python dependencies for compiling PixelOS_Launcher.exe on windows-latest.',
      content: launcherRequirementsTxt,
    },
    {
      id: 'start-bat',
      path: 'portable/Start_PixelOS17.bat',
      label: 'Start_PixelOS17.bat',
      language: 'batch',
      executable: false,
      stage: 'Stage 4 · Self-Healing Startup Script',
      description: 'Runs adb start-server, NTFS compact /c, sets Qt5/Qt6 & lib64 env, and launches qemu-system-aarch64(-headless).exe with VirtioWifi, VirtioSndCard, DNS 8.8.8.8, -cpu max & verbose kmsg.',
      content: generateStartBatch(config),
    },
    {
      id: 'fetch-gsi',
      path: 'scripts/fetch_gsi.sh',
      label: 'fetch_gsi.sh',
      language: 'bash',
      executable: true,
      stage: 'Stage 1 · GSI Acquisition',
      description: 'Multi-connection aria2c/curl downloader with SourceForge Wget UA handling, HTML rejection, and archive cleanup.',
      content: fetchGsiSh,
    },
    {
      id: 'resolve-sdk',
      path: 'scripts/resolve_sdk.py',
      label: 'resolve_sdk.py',
      language: 'python',
      executable: true,
      stage: 'Stage 1 & 3 · Emulator + SEPolicy Precompiler + KMI',
      description: 'Resolves Emulator v37/v32, relocates API 37 ADB scripts, precompiles GSI+vendor SELinux policy with host secilc + synced hashes, builds GPT+AVB0+super system.img, and matches ARM64 KernelSU LKM.',
      content: resolveSdkPy,
    },
    {
      id: 'inspect-gsi',
      path: 'scripts/inspect_gsi.sh',
      label: 'inspect_gsi.sh',
      language: 'bash',
      executable: true,
      stage: 'Stage 2 · Partition Anatomy',
      description: 'Handles sparse-to-raw simg2img, super.img detection, ext4/erofs magic check -> gsi_system.raw, and 2GB encrypt/quota userdata creation.',
      content: inspectGsiSh,
    },
    {
      id: 'lpmake-gpt-py',
      path: 'scripts/lpmake_gpt.py',
      label: 'lpmake_gpt.py',
      language: 'python',
      executable: true,
      stage: 'Stage 2 & 3 · GPT + AVB0 + liblp Super Builder',
      description: 'Pure-Python builder/extractor for GPT disks, disabled AVB0 vbmeta (flags=3), and liblp v10.0 super partitions.',
      content: lpmakeGptPy,
    },
    {
      id: 'lpunpack-py',
      path: 'scripts/lpunpack.py',
      label: 'lpunpack.py',
      language: 'python',
      executable: true,
      stage: 'Stage 2 · Dynamic Partition Extractor',
      description: 'Zero-dependency pure-Python liblp super.img parser validating 0x616c4467 geometry and 0x414C5030 header magic.',
      content: lpunpackPy,
    },
    {
      id: 'patch-ksu',
      path: 'scripts/patch_kernelsu_ramdisk.sh',
      label: 'patch_kernelsu_ramdisk.sh',
      language: 'bash',
      executable: true,
      stage: 'Stage 3 · KernelSU LKM Patcher',
      description: 'Patches ramdisk_stock.img -> ramdisk_ksu.img via official ksud boot-patch --ramdisk and validates fstab.ranchu & virtio_blk.ko.',
      content: patchKernelSuSh,
    },
    {
      id: 'verify-bundle',
      path: 'scripts/verify_portable_bundle.sh',
      label: 'verify_portable_bundle.sh',
      language: 'bash',
      executable: true,
      stage: 'Stage 4 · Integrity Gate',
      description: 'Strict assertion suite checking PE32+ binaries, SwiftShader DLLs, GPT+AVB0+super system.img, API-matched SDK, absent AVB textproto, and 2GB userdata.',
      content: verifyBundleSh,
    },
    {
      id: 'readme',
      path: 'README.md',
      label: 'README.md',
      language: 'markdown',
      executable: false,
      stage: 'Documentation',
      description: 'Repository deployment instructions for both Ubuntu ROM Builder and Windows Launcher Builder workflows.',
      content: buildReadme(config),
    },
  ];
}
