@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set LOG=recover_resident.txt

echo ==== status before recovery ==== > "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1

echo ==== restore --force (loads a non-park image to settle ACPI) ==== >> "%LOG%"
RRSpoof.exe restore --force >> "%LOG%" 2>&1
set RESTORE_EXIT=%errorlevel%
echo restore_exit=%RESTORE_EXIT% >> "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1

if not "%RESTORE_EXIT%"=="0" (
    echo RECOVERY ABORTED: restore failed; journals may still be active >> "%LOG%"
    type "%LOG%"
    exit /b 1
)

echo ==== apply resident (no park) ==== >> "%LOG%"
RRSpoof.exe apply --new-id --no-park >> "%LOG%" 2>&1
set APPLY_EXIT=%errorlevel%
echo apply_exit=%APPLY_EXIT% >> "%LOG%"

if not "%APPLY_EXIT%"=="0" (
    echo APPLY FAILED: exit %APPLY_EXIT%; no launch path is valid >> "%LOG%"
    type "%LOG%"
    exit /b %APPLY_EXIT%
)

echo ==== stat ==== >> "%LOG%"
RRSpoof.exe stat >> "%LOG%" 2>&1

echo ==== diskcheck ==== >> "%LOG%"
RRSpoof.exe diskcheck >> "%LOG%" 2>&1
echo check_exit=%errorlevel% >> "%LOG%"

echo ==== consistency ==== >> "%LOG%"
RRSpoof.exe consistency >> "%LOG%" 2>&1

echo ==== identity views ==== >> "%LOG%"
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List; Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List; Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber | Format-List" >> "%LOG%" 2>&1

echo ==== preflight (resident override) ==== >> "%LOG%"
RRSpoof.exe preflight --allow-resident >> "%LOG%" 2>&1
set PREFLIGHT_EXIT=%errorlevel%
echo preflight_exit=%PREFLIGHT_EXIT% >> "%LOG%"
if not "%PREFLIGHT_EXIT%"=="0" (
    echo LAUNCH BLOCKED: preflight is NOT READY >> "%LOG%"
    echo ==== final status ==== >> "%LOG%"
    RRSpoof.exe status >> "%LOG%" 2>&1
    type "%LOG%"
    exit /b 3
)

echo ==== final status ==== >> "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1
echo recover_done >> "%LOG%"

type "%LOG%"
exit /b %APPLY_EXIT%
