@echo off
cd /d "%~dp0"
set LOG=finish.txt
echo ==== finish: restore after interrupted postboot ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== restore --force ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
echo ==== status ==== >> %LOG%
RRSpoof.exe status >> %LOG% 2>&1
echo ==== WMI after restore ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== diskprobe (must be real) ==== >> %LOG%
RRSpoof.exe diskprobe >> %LOG% 2>&1
echo probe_exit=%errorlevel% >> %LOG%
echo ==== stat final ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo finish_done >> %LOG%
