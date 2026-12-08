@echo off
cd /d "%~dp0"
set LOG=cache_probe.txt
echo ==== cache probe start ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== 1: before (provider cache as-is) ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 2: kill WmiPrvSE only ==== >> %LOG%
powershell -NoProfile -Command "Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 2; 'wmi killed'" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 3: restart StorSvc ==== >> %LOG%
powershell -NoProfile -Command "Restart-Service StorSvc -Force; Start-Sleep -Seconds 3; 'storsvc restarted'" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 4: Get-Disk (MSFT_Disk) ==== >> %LOG%
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 5: stat final ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo cache_probe_done >> %LOG%
