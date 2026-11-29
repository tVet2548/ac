@echo off
setlocal enabledelayedexpansion

:: Zero-Install Portable Root Resolution (Emergency CLI Fallback)
set "VM_ROOT=%~dp0"
if "%VM_ROOT:~-1%"=="\" set "VM_ROOT=%VM_ROOT:~0,-1%"

set "ANDROID_SDK_HOME=%VM_ROOT%\data"
set "ANDROID_AVD_HOME=%VM_ROOT%\avd"
set "ANDROID_EMULATOR_HOME=%VM_ROOT%\data\.android"
set "EMU_EXE=%VM_ROOT%\emulator\emulator.exe"
set "ADB_EXE=%VM_ROOT%\emulator\platform-tools\adb.exe"
set "KSU_APK=%VM_ROOT%\tools\apk\KernelSU.apk"
set "ROM_DIR=%VM_ROOT%\rom_data"

if "%~1"=="--post-boot" goto :post_boot

if not exist "%ANDROID_SDK_HOME%\.android" mkdir "%ANDROID_SDK_HOME%\.android"

if not exist "%EMU_EXE%" (
    echo [ERROR] Missing emulator.exe at "%EMU_EXE%"
    pause
    exit /b 1
)

echo ============================================================================
echo   PixelOS 17 Portable Android VM (KernelSU LKM + ANGLE DX11)
echo   Hardware Profile: __VM_CORES__ Cores / __VM_MEMORY_MB__ MB RAM / GPU: __GPU_BACKEND__
echo ============================================================================
echo.

if exist "%ADB_EXE%" (
    start "" /b cmd /c ""%~f0" --post-boot"
)

"%EMU_EXE%" ^
  -avd PixelOS17 ^
  -sysdir "%ROM_DIR%" ^
  -kernel "%ROM_DIR%\kernel-ranchu" ^
  -ramdisk "%ROM_DIR%\ramdisk_ksu.img" ^
  -system "%ROM_DIR%\system.img" ^
  -vendor "%ROM_DIR%\vendor.img" ^
  -data "%ROM_DIR%\userdata.img" ^
  -cores __VM_CORES__ ^
  -memory __VM_MEMORY_MB__ ^
  -gpu __GPU_BACKEND__ ^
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
if %RETRIES% GEQ 180 exit /b 0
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
