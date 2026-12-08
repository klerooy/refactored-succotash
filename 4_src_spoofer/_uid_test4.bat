@echo off
cd /d "%~dp0"
set LOG=uid_test4.txt
echo ==== uid_test4 start ==== > %LOG%
echo ==== A: before ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion | Format-List" >> %LOG% 2>&1
echo ==== B: restart spaces controller ==== >> %LOG%
pnputil /restart-device "ROOT\SPACEPORT\0000" >> %LOG% 2>&1
echo restart_exit=%errorlevel% >> %LOG%
timeout /t 10 /nobreak >> %LOG% 2>&1
echo ==== C: after controller restart ==== >> %LOG%
powershell -NoProfile -Command "Get-PnpDevice -InstanceId 'ROOT\SPACEPORT\0000' | Select-Object Status,Problem | Format-List; Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion | Format-List" >> %LOG% 2>&1
echo ==== D: Discover(2) ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=2}; 'discover=' + $r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion | Format-List" >> %LOG% 2>&1
echo ==== E: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo uid_test4_done >> %LOG%
type %LOG%
