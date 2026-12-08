@echo off
cd /d "%~dp0"
set LOG=cache2.txt
echo ==== cache2 start ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== 1: before ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 2: Update-HostStorageCache ==== >> %LOG%
powershell -NoProfile -Command "Update-HostStorageCache; 'updated'" >> %LOG% 2>&1
echo ==== 3: after Update-HostStorageCache ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== 4: Update-StorageProviderCache Full ==== >> %LOG%
powershell -NoProfile -Command "Update-StorageProviderCache -DiscoveryLevel Full -ErrorAction SilentlyContinue; 'updated2'" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== 5: stat final ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo cache2_done >> %LOG%
