@echo off
cd /d "%~dp0"
set LOG=wwn_probe.txt
echo ==== wwn probe start ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== C: and D: props 1-3 ==== >> %LOG%
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0_probe_wwn2.ps1" >> %LOG% 2>&1
echo ==== Get-PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo wwn_probe_done >> %LOG%
