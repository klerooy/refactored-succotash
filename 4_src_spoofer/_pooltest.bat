@echo off
rem _pooltest.bat - exercise the big-pool disk sweep with the IOCTL hook
rem disarmed.  Run elevated; restores at the end so a surviving boot is clean.
setlocal
cd /d "%~dp0"
set "LOG=pooltest.txt"
set "RR=RRSpoof.exe"
set "FLAGS=--new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-hook --no-gpt --no-efi --no-boot --no-acpi --no-gpu-uuid"

echo ==== pool test %DATE% %TIME% ==== > %LOG%
echo ==== restore prior state (reverse sweep, hook disarmed) ==== >> %LOG%
"%RR%" restore --force --verbose >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
"%RR%" status >> %LOG% 2>&1

echo ==== apply disk pool sweep (IOCTL hook disarmed) ==== >> %LOG%
"%RR%" apply %FLAGS% >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
"%RR%" stat >> %LOG% 2>&1

echo ==== force fresh inquiry copies while the sweep state is live ==== >> %LOG%
"%RR%" diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber | Format-List; Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber | Format-List" >> %LOG% 2>&1

echo ==== hold 45s for any late pool corruption ==== >> %LOG%
ping -n 46 127.0.0.1 >nul

"%RR%" stat >> %LOG% 2>&1
"%RR%" diskcheck >> %LOG% 2>&1
echo check2_exit=%errorlevel% >> %LOG%

echo ==== restore / disarm ==== >> %LOG%
"%RR%" restore --force --verbose >> %LOG% 2>&1
echo restore2_exit=%errorlevel% >> %LOG%
"%RR%" status >> %LOG% 2>&1
echo pooltest_done >> %LOG%
type %LOG%
