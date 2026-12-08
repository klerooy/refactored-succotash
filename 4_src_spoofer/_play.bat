@echo off
cd /d "%~dp0"
set LOG=play.txt
echo ==== arm disk-only before the game ==== > %LOG%
RRSpoof.exe status >> %LOG% 2>&1
echo ==== restore prior journal (so --new-id can rotate) ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
RRSpoof.exe apply --new-id >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
echo ==== stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== diskcheck ==== >> %LOG%
RRSpoof.exe diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%
echo ==== WMI / Win32 ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List; Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List; Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== final stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo play_done >> %LOG%
type %LOG%
