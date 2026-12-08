@echo off
cd /d "%~dp0"
set LOG=uid_test3.txt
echo ==== uid_test3 start ==== > %LOG%
echo ==== A: pids before ==== >> %LOG%
powershell -NoProfile -Command "Get-Process smphost,WmiPrvSE,StorSvc -ErrorAction SilentlyContinue | Select-Object Id,ProcessName,StartTime | Format-Table -AutoSize | Out-String -Width 90; Get-PhysicalDisk | Select-Object DeviceId,UniqueId,FirmwareVersion | Format-Table -AutoSize | Out-String -Width 100" >> %LOG% 2>&1
echo ==== B: kill all WmiPrvSE (provider host), re-query ==== >> %LOG%
powershell -NoProfile -Command "Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 3; Get-PhysicalDisk | Select-Object DeviceId,UniqueId,FirmwareVersion | Format-Table -AutoSize | Out-String -Width 100" >> %LOG% 2>&1
echo ==== C: restart smphost ==== >> %LOG%
powershell -NoProfile -Command "try { Restart-Service smphost -Force -ErrorAction Stop; 'restart ok' } catch { 'restart ERR: ' + $_.Exception.Message }; Start-Sleep -Seconds 4; Get-Service smphost | Select-Object Name,Status | Format-Table -AutoSize | Out-String -Width 60" >> %LOG% 2>&1
echo ==== D: discover + query after smphost restart ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=2}; 'discover=' + $r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion,FruId | Format-List" >> %LOG% 2>&1
echo ==== E: pids after ==== >> %LOG%
powershell -NoProfile -Command "Get-Process smphost,WmiPrvSE,StorSvc -ErrorAction SilentlyContinue | Select-Object Id,ProcessName,StartTime | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== F: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo uid_test3_done >> %LOG%
type %LOG%
