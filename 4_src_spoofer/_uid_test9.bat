@echo off
cd /d "%~dp0"
set LOG=uid_test9.txt
echo ==== uid_test9 start ==== > %LOG%
echo ==== stat A ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== Discover(2) provider ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p=Get-StorageProvider; $r=Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=[uint16]2}; 'r='+$r.ReturnValue; Get-PhysicalDisk | Select-Object DeviceId,UniqueId,FirmwareVersion | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== stat B ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== Discover(3) provider ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p=Get-StorageProvider; $r=Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=[uint16]3}; 'r='+$r.ReturnValue; Get-PhysicalDisk | Select-Object DeviceId,UniqueId,FirmwareVersion | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== stat C ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== Discover(3) RootObject=subsystem ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p=Get-StorageProvider; $ss=Get-StorageSubSystem; try { $r=Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=[uint16]3; RootObject=$ss}; 'r='+$r.ReturnValue } catch { 'ERR '+$_.Exception.Message }; Get-PhysicalDisk | Select-Object DeviceId,UniqueId,FirmwareVersion | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== stat D ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== subsystem current cache level ==== >> %LOG%
powershell -NoProfile -Command "Get-StorageSubSystem | Select-Object FriendlyName,CurrentCacheLevel | Format-List" >> %LOG% 2>&1
echo uid_test9_done >> %LOG%
type %LOG%
