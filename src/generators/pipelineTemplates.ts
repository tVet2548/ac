import buildLauncherYml from '../../.github/workflows/build-launcher.yml?raw';
import pixelosLauncherPy from '../../launcher/pixelos_launcher.py?raw';
import launcherRequirementsTxt from '../../launcher/requirements.txt?raw';
import fetchGsiSh from '../../scripts/fetch_gsi.sh?raw';
import inspectGsiSh from '../../scripts/inspect_gsi.sh?raw';
import lpunpackPy from '../../scripts/lpunpack.py?raw';
import patchKernelSuSh from '../../scripts/patch_kernelsu_ramdisk.sh?raw';
import resolveSdkPy from '../../scripts/resolve_sdk.py?raw';
import verifyBundleSh from '../../scripts/verify_portable_bundle.sh?raw';

export type GkiPreference = 'auto-6.6-to-6.1' | '6.6-only' | '6.1-only';
export type GpuBackend = 'angle_indirect' | 'swiftshader_indirect' | 'host';

export interface PipelineConfig {
  gsiUrl: string;
  gkiPreference: GkiPreference;
  vmCores: number;
  memoryMb: number;
  gpuBackend: GpuBackend;
  tcgMultiThread: boolean;
  disableBootAnim: boolean;
  autoInstallKsu: boolean;
  animationScale: string;
  splitVolumeMb: number;
  releaseTagPrefix: string;
}

export const DEFAULT_PIPELINE_CONFIG: PipelineConfig = {
  gsiUrl: 'https://sourceforge.net/projects/oneos-mirror/files/images/OneOS_PixelOS17_POCOF7.img.gz/download',
  gkiPreference: 'auto-6.6-to-6.1',
  vmCores: 4,
  memoryMb: 4096,
  gpuBackend: 'angle_indirect',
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
    target: 'emulator/emulator.exe & emulator/platform-tools/adb.exe',
    check: 'SHA-1 XML checksum + recursive verify emulator.exe, qemu-system-aarch64.exe (windows-x86_64), adb.exe',
    threshold: 'PE32+ x86-64 executable magic verified via file (with revision fallback)',
    onFailure: 'Try previous emulator revision or exit 1 if binary missing',
  },
  {
    id: 'angle-dlls',
    stage: 'Stage 1: Acquisition',
    target: 'ANGLE DirectX 11 Libraries',
    check: 'Recursively assert libEGL.dll and libGLESv2.dll exist inside emulator/',
    threshold: 'Both DLLs present (non-zero)',
    onFailure: 'exit 1 to protect Intel HD 2500 rendering path',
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
    target: 'Dynamic super.img container',
    check: 'Inspect offset 4096 for LP_METADATA_GEOMETRY_MAGIC (0x616c4467)',
    threshold: 'Extracts system_a / system -> rom_data/system.img',
    onFailure: 'lpunpack.py aborts on missing system extent',
  },
  {
    id: 'system-fs',
    stage: 'Stage 2: Partitions',
    target: 'rom_data/system.img filesystem',
    check: 'Verify ext4 magic (0xEF53 @ 1080) or erofs magic (0xE0F5E1E2 @ 1024)',
    threshold: 'Valid ext4 or erofs superblock',
    onFailure: 'exit 1 if unrecognized filesystem',
  },
  {
    id: 'sparse-userdata',
    stage: 'Stage 2: Partitions',
    target: 'rom_data/userdata.img',
    check: 'truncate -s 8G + mkfs.ext4 -F -L data',
    threshold: '8,589,934,592 bytes virtual, < 150 MB physical blocks',
    onFailure: 'mkfs.ext4 failure aborts build',
  },
  {
    id: 'kmi-match',
    stage: 'Stage 3: KernelSU',
    target: 'rom_data/kernel-ranchu KMI vs tiann/KernelSU',
    check: 'Regex Linux version X.Y.Z-androidNN-M -> match *_kernelsu.ko (AOSP + google_apis fallback)',
    threshold: '100% exact KMI match (GKI 6.6 -> fallback 6.1)',
    onFailure: 'exit 1 if no AOSP/Google APIs ARM64 kernel matches official KSU release',
  },
  {
    id: 'ramdisk-cpio',
    stage: 'Stage 3: KernelSU',
    target: 'rom_data/ramdisk_stock.img & ramdisk_ksu.img',
    check: 'Preserve ramdisk_stock.img + ksud boot-patch --ramdisk -> assert init, init.real, kernelsu.ko',
    threshold: 'Both Stock & KSU ramdisks present and verified',
    onFailure: 'exit 1 if any entry missing after patching',
  },
  {
    id: 'portable-paths',
    stage: 'Stage 4: Portable VM',
    target: 'Synchronized rom_data/ & tools/apk/KernelSU.apk',
    check: 'Relative %~dp0 / sys.executable pathing, 12 core files + recursive QEMU & ANGLE DLLs',
    threshold: 'All required ROM bundle files & PE32+ binaries verified',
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
    target: '7z Multi-Volume Release Archives',
    check: 'Check every .7z.* volume file byte count before upload',
    threshold: '< 2,040,109,465 bytes (1.9 GiB hard cap)',
    onFailure: 'exit 1 before GitHub Release upload',
  },
];

export function generateWorkflowYaml(config: PipelineConfig): string {
  const noAnimFlag = config.disableBootAnim ? '-no-snapshot -no-boot-anim' : '-no-snapshot';
  const qemuFlag = config.tcgMultiThread ? '-qemu -accel tcg,thread=multi' : '';
  return `name: Build PixelOS 17 Portable Android VM

on:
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
          - "auto-6.6-to-6.1"
          - "6.6-only"
          - "6.1-only"
      vm_cores:
        description: "CPU cores allocated to QEMU/Emulator (i5-3475S = 4 physical cores)"
        required: true
        default: "${config.vmCores}"
      vm_memory_mb:
        description: "RAM in MB allocated to VM"
        required: true
        default: "${config.memoryMb}"
      gpu_backend:
        description: "Emulator GPU backend (angle_indirect uses DirectX 11 on Intel HD 2500)"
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
            python3 \\
            python3-lxml \\
            xxd

      - name: Stage 1A — Download and verify GSI image
        run: |
          set -euo pipefail
          bash scripts/fetch_gsi.sh "\${{ inputs.gsi_url }}" "$WORKDIR/gsi"
          df -h /

      - name: Stage 2 — Dissect GSI, unpack sparse/super, and build 8GB sparse userdata
        run: |
          set -euo pipefail
          bash scripts/inspect_gsi.sh "$WORKDIR/gsi" "$WORKDIR/$PORTABLE_DIR_NAME/rom_data"
          df -h /

      - name: Stage 1B & 3 — Resolve Google SDK (Emulator + ADB + ARM64 GKI) and patch KernelSU LKM
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
        run: |
          set -euo pipefail
          python3 scripts/resolve_sdk.py \\
            --workdir "$WORKDIR/sdk" \\
            --portable-dir "$WORKDIR/$PORTABLE_DIR_NAME" \\
            --gki-preference "\${{ inputs.gki_preference }}" \\
            --ksu-workdir "$WORKDIR/ksu"
          bash scripts/patch_kernelsu_ramdisk.sh \\
            "$WORKDIR/$PORTABLE_DIR_NAME/rom_data" \\
            "$WORKDIR/ksu" \\
            "$WORKDIR/$PORTABLE_DIR_NAME/tools/apk"
          rm -rf "$WORKDIR/sdk" "$WORKDIR/ksu"
          df -h /

      - name: Stage 4A — Assemble Portable VM configuration, launcher, and run strict assertions
        run: |
          set -euo pipefail
          PORTABLE_DIR="$WORKDIR/$PORTABLE_DIR_NAME"
          mkdir -p "$PORTABLE_DIR/avd/PixelOS17.avd" "$PORTABLE_DIR/data" "$PORTABLE_DIR/tools/scrcpy"

          sed \\
            -e "s|__VM_CORES__|\${{ inputs.vm_cores }}|g" \\
            -e "s|__VM_MEMORY_MB__|\${{ inputs.vm_memory_mb }}|g" \\
            -e "s|__GPU_BACKEND__|\${{ inputs.gpu_backend }}|g" \\
            -e "s|__NO_ANIM_FLAGS__|${noAnimFlag}|g" \\
            -e "s|__QEMU_TCG_FLAGS__|${qemuFlag}|g" \\
            -e "s|__ANIM_SCALE__|${config.animationScale}|g" \\
            portable/Run_PixelOS.bat > "$PORTABLE_DIR/Run_PixelOS.bat"
          unix2dos "$PORTABLE_DIR/Run_PixelOS.bat" 2>/dev/null || sed -i 's/$/\\r/' "$PORTABLE_DIR/Run_PixelOS.bat"

          cat > "$PORTABLE_DIR/avd/PixelOS17.ini" << 'EOF'
          avd.ini.encoding=UTF-8
          path=avd/PixelOS17.avd
          path.rel=avd/PixelOS17.avd
          target=android-35
          EOF

          cat > "$PORTABLE_DIR/avd/PixelOS17.avd/config.ini" << EOF
          AvdId=PixelOS17
          abi.type=arm64-v8a
          avd.ini.displayname=PixelOS 17 Portable
          avd.ini.encoding=UTF-8
          disk.dataPartition.size=8192M
          hw.accelerometer=yes
          hw.audioInput=yes
          hw.battery=yes
          hw.camera.back=emulated
          hw.camera.front=emulated
          hw.cpu.arch=arm64
          hw.cpu.ncore=\${{ inputs.vm_cores }}
          hw.dPad=no
          hw.device.name=pixel_7
          hw.gps=yes
          hw.gpu.enabled=yes
          hw.gpu.mode=\${{ inputs.gpu_backend }}
          hw.initialOrientation=Portrait
          hw.keyboard=yes
          hw.lcd.density=420
          hw.lcd.height=2400
          hw.lcd.width=1080
          hw.mainKeys=no
          hw.ramSize=\${{ inputs.vm_memory_mb }}
          hw.sdCard=no
          hw.sensors.orientation=yes
          hw.sensors.proximity=yes
          runtime.network.latency=none
          runtime.network.speed=full
          showDeviceFrame=no
          skin.dynamic=yes
          vm.heapSize=512
          EOF

          bash scripts/verify_portable_bundle.sh "$PORTABLE_DIR"

      - name: Stage 4B — Compress split 7z archives (< 1.9GB) and generate SHA256SUMS
        run: |
          set -euo pipefail
          mkdir -p "$WORKDIR/release"
          cd "$WORKDIR"
          7z a -t7z -mx=5 -mmt=on "-v\${{ inputs.split_volume_mb }}m" \\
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
            - **GSI Source**: \`\${{ inputs.gsi_url }}\`
            - **Root**: Dual \`rom_data/ramdisk_stock.img\` & \`ramdisk_ksu.img\` (Official \`tiann/KernelSU\` LKM)
            - **Hardware Target**: Intel Core i5-3475S (\`\${{ inputs.vm_cores }}\` cores, \`\${{ inputs.vm_memory_mb }}\` MB RAM) + Intel HD 2500 (\`-gpu \${{ inputs.gpu_backend }}\`)
            - **Desktop GUI**: Pair with \`PixelOS_Launcher_Portable.zip\` from the Launcher Release workflow.
          files: |
            /tmp/vm_build/release/PixelOS17_Portable.7z*
            /tmp/vm_build/release/SHA256SUMS.txt
`;
}

export function generateRunBatch(config: PipelineConfig): string {
  const noAnimFlag = config.disableBootAnim ? '-no-snapshot -no-boot-anim' : '-no-snapshot';
  const qemuFlag = config.tcgMultiThread ? '-qemu -accel tcg,thread=multi' : '';
  const postBootSpawn = config.autoInstallKsu
    ? `if exist "%ADB_EXE%" (
    start "" /b cmd /c ""%~f0" --post-boot"
)
`
    : '';
  const apkInstallBlock = config.autoInstallKsu
    ? `if exist "%KSU_APK%" (
    "%ADB_EXE%" install -r -d "%KSU_APK%" >nul 2>&1
)`
    : '';

  return `@echo off
setlocal enabledelayedexpansion

:: Zero-Install Portable Root Resolution (Emergency CLI Fallback)
set "VM_ROOT=%~dp0"
if "%VM_ROOT:~-1%"=="\\" set "VM_ROOT=%VM_ROOT:~0,-1%"

set "ANDROID_SDK_HOME=%VM_ROOT%\\data"
set "ANDROID_AVD_HOME=%VM_ROOT%\\avd"
set "ANDROID_EMULATOR_HOME=%VM_ROOT%\\data\\.android"
set "EMU_EXE=%VM_ROOT%\\emulator\\emulator.exe"
set "ADB_EXE=%VM_ROOT%\\emulator\\platform-tools\\adb.exe"
set "KSU_APK=%VM_ROOT%\\tools\\apk\\KernelSU.apk"
set "ROM_DIR=%VM_ROOT%\\rom_data"

if "%~1"=="--post-boot" goto :post_boot

if not exist "%ANDROID_SDK_HOME%\\.android" mkdir "%ANDROID_SDK_HOME%\\.android"

if not exist "%EMU_EXE%" (
    echo [ERROR] Missing emulator.exe at "%EMU_EXE%"
    pause
    exit /b 1
)

echo ============================================================================
echo   PixelOS 17 Portable Android VM (KernelSU LKM + ANGLE DX11)
echo   Hardware Profile: ${config.vmCores} Cores / ${config.memoryMb} MB RAM / GPU: ${config.gpuBackend}
echo ============================================================================
echo.

${postBootSpawn}
"%EMU_EXE%" ^
  -avd PixelOS17 ^
  -sysdir "%ROM_DIR%" ^
  -kernel "%ROM_DIR%\\kernel-ranchu" ^
  -ramdisk "%ROM_DIR%\\ramdisk_ksu.img" ^
  -system "%ROM_DIR%\\system.img" ^
  -vendor "%ROM_DIR%\\vendor.img" ^
  -data "%ROM_DIR%\\userdata.img" ^
  -cores ${config.vmCores} ^
  -memory ${config.memoryMb} ^
  -gpu ${config.gpuBackend} ^
  ${noAnimFlag} ${qemuFlag ? `^\n  ${qemuFlag}` : ''}

goto :eof

:post_boot
"%ADB_EXE%" wait-for-device >nul 2>&1
set /a RETRIES=0
:wait_boot_loop
set "BOOT_VAL="
for /f "delims=" %%A in ('"%ADB_EXE%" shell getprop sys.boot_completed 2^>nul') do set "BOOT_VAL=%%A"
if "%BOOT_VAL%"=="1" goto :boot_ready
set /a RETRIES+=1
if %RETRIES% GEQ 180 exit /b 0
timeout /t 2 /nobreak >nul
goto :wait_boot_loop

:boot_ready
${apkInstallBlock}
"%ADB_EXE%" shell settings put global window_animation_scale ${config.animationScale} >nul 2>&1
"%ADB_EXE%" shell settings put global transition_animation_scale ${config.animationScale} >nul 2>&1
"%ADB_EXE%" shell settings put global animator_duration_scale ${config.animationScale} >nul 2>&1
echo [POST-BOOT] Post-boot ADB configuration applied (animation scale ${config.animationScale}x).
exit /b 0
`;
}

export function buildReadme(config: PipelineConfig): string {
  return `# PixelOS 17 Android Portable VM & Desktop Launcher

Generated by **PixelOS VM Studio**. Push this repository bundle to GitHub and execute both workflows in **Actions**:

1. **\`Build PixelOS 17 Portable Android VM\`** (\`ubuntu-latest\`): Downloads the GSI, dissects sparse/super partitions, resolves Google Windows Emulator + ARM64 GKI kernel, builds \`rom_data/ramdisk_stock.img\` & \`rom_data/ramdisk_ksu.img\`, and publishes split \`< 1.9 GB\` 7z archives to GitHub Releases.
2. **\`Build PixelOS Desktop Launcher (Windows x64)\`** (\`windows-latest\`): Downloads latest \`Genymobile/scrcpy\` win64 into \`tools/scrcpy/\`, compiles standalone \`PixelOS_Launcher.exe\` with PyInstaller, and publishes \`PixelOS_Launcher_Portable.zip\` to GitHub Releases.

## Configured Profile
- **Default GSI URL**: \`${config.gsiUrl}\`
- **GKI Kernel Policy**: \`${config.gkiPreference}\`
- **Hardware Profile**: ${config.vmCores} CPU cores · ${config.memoryMb} MB RAM · \`-gpu ${config.gpuBackend}\`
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
      description: 'Builds rom_data/ (Stock + KernelSU ramdisks, 8GB sparse userdata), emulator/, and split < 1.9GB GitHub Releases.',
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
      description: 'Full zero-install Windows launcher with Win32 Job Object anti-zombie guard, Scrcpy DX11, Drag-and-Drop APK/XAPK, GSF ID, and +10GB resize2fs.',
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
      id: 'run-bat',
      path: 'portable/Run_PixelOS.bat',
      label: 'Run_PixelOS.bat',
      language: 'batch',
      executable: false,
      stage: 'Stage 4 · Emergency CLI Fallback',
      description: 'Standalone %~dp0 batch launcher synchronized to rom_data/ and emulator/platform-tools/.',
      content: generateRunBatch(config),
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
      stage: 'Stage 1 & 3 · SDK + KMI Matcher',
      description: 'Queries Google XML manifests, preserves ramdisk_stock.img, extracts KMI, and matches tiann/KernelSU LKM.',
      content: resolveSdkPy,
    },
    {
      id: 'inspect-gsi',
      path: 'scripts/inspect_gsi.sh',
      label: 'inspect_gsi.sh',
      language: 'bash',
      executable: true,
      stage: 'Stage 2 · Partition Anatomy',
      description: 'Handles sparse-to-raw simg2img, super.img detection, ext4/erofs magic check, and 8GB sparse userdata creation.',
      content: inspectGsiSh,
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
      description: 'Patches ramdisk_stock.img -> ramdisk_ksu.img via official ksud boot-patch and copies KernelSU.apk to tools/apk/.',
      content: patchKernelSuSh,
    },
    {
      id: 'verify-bundle',
      path: 'scripts/verify_portable_bundle.sh',
      label: 'verify_portable_bundle.sh',
      language: 'bash',
      executable: true,
      stage: 'Stage 4 · Integrity Gate',
      description: 'Strict assertion suite checking PE32+ Windows binaries, ANGLE DLLs, dual ramdisks, and KernelSU.apk.',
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
