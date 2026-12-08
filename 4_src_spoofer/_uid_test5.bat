@echo off
cd /d "%~dp0"
set LOG=uid_test5.txt
echo ==== uid_test5 start ==== > %LOG%
echo ==== A: before ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,UniqueIdFormat,FirmwareVersion | Format-List" >> %LOG% 2>&1
echo ==== B: disable spaces controller ==== >> %LOG%
powershell -NoProfile -Command "$d = Disable-PnpDevice -InstanceId 'ROOT\SPACEPORT\0000' -Confirm:$false -ErrorAction SilentlyContinue; 'disable done'; Get-PnpDevice -InstanceId 'ROOT\SPACEPORT\0000' | Select-Object Status,Problem | Format-List" >> %LOG% 2>&1
timeout /t 4 /nobreak >> %LOG% 2>&1
echo ==== C: enable spaces controller ==== >> %LOG%
powershell -NoProfile -Command "$e = Enable-PnpDevice -InstanceId 'ROOT\SPACEPORT\0000' -Confirm:$false -ErrorAction SilentlyContinue; 'enable done'; Start-Sleep -Seconds 6; Get-PnpDevice -InstanceId 'ROOT\SPACEPORT\0000' | Select-Object Status,Problem | Format-List" >> %LOG% 2>&1
timeout /t 6 /nobreak >> %LOG% 2>&1
echo ==== D: after re-enable ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,UniqueIdFormat,FirmwareVersion | Format-List" >> %LOG% 2>&1
echo ==== E: Discover(3) ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=3}; 'discover3=' + $r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,UniqueIdFormat | Format-List" >> %LOG% 2>&1
echo ==== F: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo uid_test5_done >> %LOG%
type %LOG%
