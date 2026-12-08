@echo off
cd /d "%~dp0"
set LOG=etw_test.txt
echo ==== etw_test start ==== > %LOG%
echo ==== enable channels ==== >> %LOG%
wevtutil sl Microsoft-Windows-StorageSpaces-Driver/Diagnostic /e:true >> %LOG% 2>&1
wevtutil sl Microsoft-Windows-StorageSpaces-Driver/Operational /e:true >> %LOG% 2>&1
echo ==== query Get-PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,UniqueId | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
timeout /t 3 /nobreak >> %LOG% 2>&1
echo ==== diagnostic events ==== >> %LOG%
powershell -NoProfile -Command "Get-WinEvent -LogName 'Microsoft-Windows-StorageSpaces-Driver/Diagnostic' -MaxEvents 25 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,LevelDisplayName,@{n='Msg';e={($_.Message -replace \"`r?`n\",' ')}} | Format-List | Out-String -Width 200" >> %LOG% 2>&1
echo ==== operational events ==== >> %LOG%
powershell -NoProfile -Command "Get-WinEvent -LogName 'Microsoft-Windows-StorageSpaces-Driver/Operational' -MaxEvents 25 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,LevelDisplayName,@{n='Msg';e={($_.Message -replace \"`r?`n\",' ')}} | Format-List | Out-String -Width 200" >> %LOG% 2>&1
echo ==== disable channels ==== >> %LOG%
wevtutil sl Microsoft-Windows-StorageSpaces-Driver/Diagnostic /e:false >> %LOG% 2>&1
wevtutil sl Microsoft-Windows-StorageSpaces-Driver/Operational /e:false >> %LOG% 2>&1
echo etw_test_done >> %LOG%
type %LOG%
