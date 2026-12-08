@echo off
cd /d "%~dp0"
set LOG=discover3.txt
echo ==== discover3 start ==== > %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== Discover level 3 ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; foreach ($lv in 3,2) { $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=$lv}; 'level=' + $lv + ' ret=' + $r.ReturnValue; Start-Sleep -Seconds 3; Get-PhysicalDisk | Select-Object DeviceId,UniqueId | Format-Table -AutoSize | Out-String -Width 100 }" >> %LOG% 2>&1
echo ==== Update-StorageProviderCache Level3 ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; try { Update-StorageProviderCache -DiscoveryLevel Level3 -ErrorAction Stop; 'ok' } catch { 'ERR ' + $_.Exception.Message }; Start-Sleep -Seconds 3; Get-PhysicalDisk | Select-Object DeviceId,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo discover3_done >> %LOG%
