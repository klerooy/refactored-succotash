@echo off
cd /d "%~dp0"
set LOG=uid_test6.txt
echo ==== uid_test6 start ==== > %LOG%
echo ==== A: before ==== >> %LOG%
powershell -NoProfile -Command "Get-Service StorSvc,smphost | Select-Object Name,Status | Format-Table -AutoSize | Out-String -Width 60; Get-PhysicalDisk | Select-Object DeviceId,UniqueId | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== B: stop StorSvc + smphost + kill WmiPrvSE ==== >> %LOG%
powershell -NoProfile -Command "Stop-Service StorSvc -Force -ErrorAction SilentlyContinue; 'StorSvc stop rc='+$?; Stop-Service smphost -Force -ErrorAction SilentlyContinue; 'smphost stop rc='+$?; Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 3; Get-Service StorSvc,smphost | Select-Object Name,Status | Format-Table -AutoSize | Out-String -Width 60" >> %LOG% 2>&1
echo ==== C: start StorSvc + smphost ==== >> %LOG%
powershell -NoProfile -Command "Start-Service smphost -ErrorAction SilentlyContinue; 'smphost start rc='+$?; Start-Service StorSvc -ErrorAction SilentlyContinue; 'StorSvc start rc='+$?; Start-Sleep -Seconds 6; Get-Service StorSvc,smphost | Select-Object Name,Status | Format-Table -AutoSize | Out-String -Width 60; Get-Process smphost,WmiPrvSE -ErrorAction SilentlyContinue | Select-Object Id,ProcessName,StartTime | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== D: Discover(3) fresh stack ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=3}; 'discover3=' + $r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion | Format-List" >> %LOG% 2>&1
echo ==== E: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo uid_test6_done >> %LOG%
type %LOG%
