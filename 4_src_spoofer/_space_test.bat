@echo off
cd /d "%~dp0"
set LOG=space_test.txt
schtasks /delete /tn RRSpoofSpaceTest /f >nul 2>&1
ping -n 21 127.0.0.1 >nul
echo ==== space_test start (%DATE% %TIME%) ==== > %LOG%
echo ==== step 0: status ==== >> %LOG%
RRSpoof.exe status >> %LOG% 2>&1
echo ==== step 1: restore (clean journals) ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
echo ==== step 2: apply disk+space hook, no ram ==== >> %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
echo ==== step 3: stat (disk + space counters) ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== step 4: Get-PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,UniqueIdFormat,FirmwareVersion,FruId | Format-List" >> %LOG% 2>&1
echo ==== step 5: MSFT_PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,UniqueId,UniqueIdFormat,FruId,FirmwareVersion | Format-List" >> %LOG% 2>&1
echo ==== step 6: Get-Disk ==== >> %LOG%
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== step 7: diskcheck ==== >> %LOG%
RRSpoof.exe diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%
echo ==== step 8: Discover(2) then re-read ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p=Get-StorageProvider; $r=Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=[uint16]2}; 'discover2='+$r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,UniqueId,UniqueIdFormat | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== step 9: stat after discover ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== step 10: restore ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore2_exit=%errorlevel% >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo space_test_done >> %LOG%
type %LOG%
