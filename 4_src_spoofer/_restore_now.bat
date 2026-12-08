@echo off
cd /d "%~dp0"
set LOG=restore_now.txt
echo ==== restore now ==== > %LOG%
RRSpoof.exe status >> %LOG% 2>&1
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion | Format-List; Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List; Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== final stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo restore_now_done >> %LOG%
type %LOG%
