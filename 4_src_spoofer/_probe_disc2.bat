@echo off
cd /d "%~dp0"
set LOG=disc_probe2.txt
echo ==== disc probe2 start ==== > %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
echo ==== apply verbose (cache discover) ==== >> %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
echo ==== Get-PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo disc_probe2_done >> %LOG%
