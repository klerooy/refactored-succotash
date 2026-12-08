@echo off
cd /d "%~dp0"
set LOG=smp_probe.txt
echo ==== smp probe start ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== 1: before ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 2: restart smphost ==== >> %LOG%
powershell -NoProfile -Command "Restart-Service smphost -Force; Start-Sleep -Seconds 4; (Get-Service smphost).Status" >> %LOG% 2>&1
echo ==== 3: after smphost restart ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 4: Get-Disk ==== >> %LOG%
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 5: storage provider view ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 6: stat final ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo smp_probe_done >> %LOG%
