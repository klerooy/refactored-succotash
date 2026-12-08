@echo off
cd /d "%~dp0"
set LOG=uid_test8.txt
echo ==== uid_test8 start ==== > %LOG%
echo ==== A: before ==== >> %LOG%
powershell -NoProfile -Command "sc.exe query spaceport | Out-String; Get-PhysicalDisk | Select-Object DeviceId,UniqueId | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== B: release userspace handles ==== >> %LOG%
powershell -NoProfile -Command "Stop-Service StorSvc -Force -ErrorAction SilentlyContinue; Stop-Service smphost -Force -ErrorAction SilentlyContinue; Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 2; 'stopped services'" >> %LOG% 2>&1
echo ==== C: sc stop spaceport ==== >> %LOG%
sc.exe stop spaceport >> %LOG% 2>&1
echo stop_exit=%errorlevel% >> %LOG%
timeout /t 4 /nobreak >> %LOG% 2>&1
powershell -NoProfile -Command "sc.exe query spaceport | Out-String; Get-PnpDevice -InstanceId 'ROOT\SPACEPORT\0000' | Select-Object Status,Problem | Format-List" >> %LOG% 2>&1
echo ==== D: sc start spaceport ==== >> %LOG%
sc.exe start spaceport >> %LOG% 2>&1
echo start_exit=%errorlevel% >> %LOG%
timeout /t 4 /nobreak >> %LOG% 2>&1
powershell -NoProfile -Command "sc.exe query spaceport | Out-String; Get-PnpDevice -InstanceId 'ROOT\SPACEPORT\0000' | Select-Object Status,Problem | Format-List" >> %LOG% 2>&1
echo ==== E: restart device + scan ==== >> %LOG%
pnputil /restart-device "ROOT\SPACEPORT\0000" >> %LOG% 2>&1
echo restart_exit=%errorlevel% >> %LOG%
pnputil /scan-devices >> %LOG% 2>&1
echo scan_exit=%errorlevel% >> %LOG%
timeout /t 6 /nobreak >> %LOG% 2>&1
echo ==== F: restart services + Discover(3) ==== >> %LOG%
powershell -NoProfile -Command "Start-Service smphost -ErrorAction SilentlyContinue; Start-Service StorSvc -ErrorAction SilentlyContinue; Start-Sleep -Seconds 5; Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=3}; 'discover3=' + $r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion | Format-List" >> %LOG% 2>&1
echo ==== G: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo uid_test8_done >> %LOG%
type %LOG%
