@echo off
cd /d "%~dp0"
set LOG=wmi3.txt
echo ==== wmi3 start ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== Get-Disk (MSFT_Disk) before ==== >> %LOG%
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== Get-PhysicalDisk before ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== flush: kill WmiPrvSE, restart StorSvc ==== >> %LOG%
powershell -NoProfile -Command "Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force; Restart-Service StorSvc -Force; Start-Sleep -Seconds 3; 'flushed'" >> %LOG% 2>&1
echo ==== Get-PhysicalDisk after flush ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== Get-Disk after flush ==== >> %LOG%
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== volume probe after flush ==== >> %LOG%
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0_probe_pdo.ps1" >> %LOG% 2>&1
echo ==== stat final ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo wmi3_done >> %LOG%
