@echo off
cd /d "%~dp0"
set LOG=cache4.txt
echo ==== cache4 start ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== disarm ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object -First 1 DeviceId,SerialNumber | Format-List" >> %LOG% 2>&1
powershell -NoProfile -Command "foreach ($lv in 2,1,0) { try { $p = Get-StorageProvider -ErrorAction Stop; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=$lv} -ErrorAction Stop; 'level=' + $lv + ' ret=' + $r.ReturnValue; Start-Sleep -Seconds 4; (Get-PhysicalDisk | Select-Object -First 1).SerialNumber | ForEach-Object { 'level=' + $lv + ' -> ' + $_ } } catch { 'level=' + $lv + ' ERR ' + $_.Exception.Message } }" >> %LOG% 2>&1
echo ==== final ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo cache4_done >> %LOG%
