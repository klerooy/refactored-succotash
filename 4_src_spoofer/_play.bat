@echo off
cd /d "%~dp0"
set LOG=play.txt
echo ==== arm disk-only before the game ==== > %LOG%
RRSpoof.exe status >> %LOG% 2>&1
echo ==== restore prior journal (so --new-id can rotate) ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
set RESTORE_EXIT=%errorlevel%
echo restore_exit=%RESTORE_EXIT% >> %LOG%
if not "%RESTORE_EXIT%"=="0" (
    echo RESTORE FAILED: exit %RESTORE_EXIT%; journals may still be active >> %LOG%
    type %LOG%
    exit /b 3
)
RRSpoof.exe apply --new-id >> %LOG% 2>&1
set APPLY_EXIT=%errorlevel%
echo apply_exit=%APPLY_EXIT% >> %LOG%
if not "%APPLY_EXIT%"=="0" (
    echo APPLY FAILED: exit %APPLY_EXIT%; no launch path is valid >> %LOG%
    type %LOG%
    exit /b 3
)
echo ==== stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== diskcheck ==== >> %LOG%
RRSpoof.exe diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%
echo ==== WMI / Win32 ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List; Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List; Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== preflight (hard gate) ==== >> %LOG%
RRSpoof.exe preflight >> %LOG% 2>&1
set PREFLIGHT_EXIT=%errorlevel%
echo preflight_exit=%PREFLIGHT_EXIT% >> %LOG%
if not "%PREFLIGHT_EXIT%"=="0" (
    echo LAUNCH BLOCKED: preflight is NOT READY >> %LOG%
    type %LOG%
    exit /b 3
)
echo ==== final stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo play_done >> %LOG%
type %LOG%
