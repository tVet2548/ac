@echo off
setlocal enabledelayedexpansion

:: Zero-Install Portable Root Resolution
set "VM_ROOT=%~dp0"
if "%VM_ROOT:~-1%"=="\" set "VM_ROOT=%VM_ROOT:~0,-1%"

set "ANDROID_SDK_ROOT=%VM_ROOT%"
set "ANDROID_SDK_HOME=%VM_ROOT%\data"
set "ANDROID_AVD_HOME=%VM_ROOT%\avd"
set "ANDROID_EMULATOR_HOME=%VM_ROOT%\data\.android"
set "EMU_DIR=%VM_ROOT%\emulator"
set "QEMU_EXE=%EMU_DIR%\qemu\windows-x86_64\qemu-system-aarch64-headless.exe"
if not exist "%QEMU_EXE%" set "QEMU_EXE=%EMU_DIR%\qemu\windows-x86_64\qemu-system-aarch64.exe"
set "ADB_EXE=%EMU_DIR%\platform-tools\adb.exe"
set "KSU_APK=%VM_ROOT%\tools\apk\KernelSU.apk"
set "ROM_DIR=%VM_ROOT%\rom_data"

if "%~1"=="--post-boot" goto :post_boot

if not exist "%ANDROID_SDK_HOME%\.android" mkdir "%ANDROID_SDK_HOME%\.android"
if not exist "%ANDROID_AVD_HOME%\PixelOS17.avd" mkdir "%ANDROID_AVD_HOME%\PixelOS17.avd"

:: Detect guest API level dynamically from rom_data\build.prop (fallback 37)
set "API_LEVEL=37"
if exist "%ROM_DIR%\build.prop" (
    for /f "tokens=2 delims==" %%A in ('findstr /b "ro.build.version.sdk=" "%ROM_DIR%\build.prop" 2^>nul') do set "API_LEVEL=%%A"
)

:: Keep PixelOS17.ini portable across any Windows drive/folder
(
    echo avd.ini.encoding=UTF-8
    echo path=%ANDROID_AVD_HOME%\PixelOS17.avd
    echo path.rel=PixelOS17.avd
    echo target=android-%API_LEVEL%
) > "%ANDROID_AVD_HOME%\PixelOS17.ini"

if not exist "%QEMU_EXE%" (
    echo [ERROR] Missing qemu-system-aarch64 executable at "%QEMU_EXE%"
    pause
    exit /b 1
)

echo ============================================================================
echo   PixelOS 17 Portable Android VM (QEMU ARM64 + SwiftShader + KernelSU)
echo   Hardware Profile: __VM_CORES__ Cores / __VM_MEMORY_MB__ MB RAM / GPU: __GPU_BACKEND__ / API %API_LEVEL%
echo ============================================================================
echo.

:: Replicate emulator.exe library/Qt env setup and launch qemu-system-aarch64 directly
:: (bypasses emulator.exe wrapper's hardcoded ARM64 apiLevel>=28 check)
set "QEMU_DIR=%EMU_DIR%\qemu\windows-x86_64"
set "LIB64_DIR=%EMU_DIR%\lib64"
set "QT_LIB_DIR=%LIB64_DIR%\qt\lib"
set "QT_PLUGINS_DIR=%LIB64_DIR%\qt\plugins"
set "SWIFT_DIR=%LIB64_DIR%\gles_swiftshader"

set "ANDROID_EMULATOR_LAUNCHER_DIR=%EMU_DIR%"
set "ANDROID_EMU_ENABLE_CRASH_REPORTING=0"
set "QT_QPA_PLATFORM_PLUGIN_PATH=%QT_PLUGINS_DIR%"
set "QT_PLUGIN_PATH=%QT_PLUGINS_DIR%"
set "QT_LOGGING_RULES=default.warning=false"
set "QT_OPENGL=software"
set "QMLSCENE_DEVICE=softwarecontext"
set "PATH=%SWIFT_DIR%;%QT_LIB_DIR%;%LIB64_DIR%;%QEMU_DIR%;%EMU_DIR%;%PATH%"

if exist "%QEMU_DIR%" (
    if exist "%SWIFT_DIR%\libEGL.dll" copy /Y "%SWIFT_DIR%\libEGL.dll" "%QEMU_DIR%\libEGL.dll" >nul 2>&1
    if exist "%SWIFT_DIR%\libGLESv2.dll" copy /Y "%SWIFT_DIR%\libGLESv2.dll" "%QEMU_DIR%\libGLESv2.dll" >nul 2>&1
    if exist "%SWIFT_DIR%\libGLES_CM.dll" copy /Y "%SWIFT_DIR%\libGLES_CM.dll" "%QEMU_DIR%\libGLES_CM.dll" >nul 2>&1
)

:: One-time NTFS transparent compression to save ~4GB disk space on Windows
if not exist "%ROM_DIR%\.ntfs_compacted" (
    echo [STORAGE] Running first-boot NTFS compression on system.img and userdata.img...
    if exist "%ROM_DIR%\system.img" compact /c "%ROM_DIR%\system.img" >nul 2>&1
    if exist "%ROM_DIR%\userdata.img" compact /c "%ROM_DIR%\userdata.img" >nul 2>&1
    echo compacted>"%ROM_DIR%\.ntfs_compacted"
)

:: Clean stale AVD running locks from previous crashed launches
if exist "%LOCALAPPDATA%\Temp\avd\running" (
    tasklist /fi "imagename eq qemu-system-aarch64*" 2>nul | find /i "qemu-system-aarch64" >nul
    if errorlevel 1 del /f /q "%LOCALAPPDATA%\Temp\avd\running\*" >nul 2>&1
)

:: Ensure ADB daemon on port 5037 is alive before emulator launch
if exist "%ADB_EXE%" (
    echo [ADB] Starting ADB server on port 5037...
    "%ADB_EXE%" start-server >nul 2>&1
    start "" /b cmd /c ""%~f0" --post-boot"
)

:: Sync encryptionkey.img and cache.img into AVD folder so avdInfo_getDevicePath computes androidboot.boot_devices=a003600.virtio_mmio
if exist "%ROM_DIR%\encryptionkey.img" if not exist "%ANDROID_AVD_HOME%\PixelOS17.avd\encryptionkey.img" copy /Y "%ROM_DIR%\encryptionkey.img" "%ANDROID_AVD_HOME%\PixelOS17.avd\encryptionkey.img" >nul 2>&1
if exist "%ROM_DIR%\cache.img" if not exist "%ANDROID_AVD_HOME%\PixelOS17.avd\cache.img" copy /Y "%ROM_DIR%\cache.img" "%ANDROID_AVD_HOME%\PixelOS17.avd\cache.img" >nul 2>&1

set ENC_ARG=
if exist "%ANDROID_AVD_HOME%\PixelOS17.avd\encryptionkey.img" (
    set "ENC_ARG=-encryption-key "%ANDROID_AVD_HOME%\PixelOS17.avd\encryptionkey.img""
) else if exist "%ROM_DIR%\encryptionkey.img" (
    set "ENC_ARG=-encryption-key "%ROM_DIR%\encryptionkey.img""
)

set CACHE_ARG=-no-cache
if exist "%ANDROID_AVD_HOME%\PixelOS17.avd\cache.img" set "CACHE_ARG=-cache "%ANDROID_AVD_HOME%\PixelOS17.avd\cache.img""

"%QEMU_EXE%" ^
  -avd PixelOS17 ^
  -sysdir "%ROM_DIR%" ^
  -kernel "%ROM_DIR%\kernel-ranchu" ^
  -ramdisk "%ROM_DIR%\ramdisk_ksu.img" ^
  -system "%ROM_DIR%\system.img" ^
  -vendor "%ROM_DIR%\vendor.img" ^
  %ENC_ARG% ^
  -data "%ROM_DIR%\userdata.img" ^
  %CACHE_ARG% ^
  -cores __VM_CORES__ ^
  -memory __VM_MEMORY_MB__ ^
  -gpu __GPU_BACKEND__ ^
  -accel off ^
  -feature -WindowsHypervisorPlatform,-Vulkan,-VirtioSndCard,-VirtioWifi,-VirtioVsockPipe,-VirtioInput ^
  -no-snapshot -no-snapshot-save -no-snapshot-load ^
  -show-kernel -verbose -selinux permissive -no-audio -no-window ^
  __NO_ANIM_FLAGS__ ^
  __QEMU_TCG_FLAGS__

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
if exist "%KSU_APK%" (
    "%ADB_EXE%" install -r -d "%KSU_APK%" >nul 2>&1
)
"%ADB_EXE%" shell settings put global window_animation_scale __ANIM_SCALE__ >nul 2>&1
"%ADB_EXE%" shell settings put global transition_animation_scale __ANIM_SCALE__ >nul 2>&1
"%ADB_EXE%" shell settings put global animator_duration_scale __ANIM_SCALE__ >nul 2>&1
echo [POST-BOOT] KernelSU.apk installed and animation scale set to __ANIM_SCALE__x.
exit /b 0
