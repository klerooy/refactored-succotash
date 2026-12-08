@echo off
cd /d "%~dp0"
set LOG=uid_test1.txt
echo ==== uid_test1 start ==== > %LOG%
echo ==== arm disk-only (no ram), discover happens inside apply ==== >> %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
echo ==== A: baseline WMI === >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,SerialNumber,UniqueId | Format-List; Get-Disk | Select-Object Number,UniqueId | Format-Table -AutoSize | Out-String -Width 100" >> %LOG% 2>&1
echo ==== B: binary pool sweep === >> %LOG%
RRSpoof.exe ram --verbose >> %LOG% 2>&1
echo ram_exit=%errorlevel% >> %LOG%
echo ==== C: discover after sweep === >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=2}; 'discover=' + $r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== D: restart smphost + StorSvc, discover === >> %LOG%
powershell -NoProfile -Command "try { Restart-Service smphost -Force -ErrorAction Stop; 'smphost ok' } catch { 'smphost ERR ' + $_.Exception.Message }; Start-Sleep -Seconds 2; try { Restart-Service StorSvc -Force -ErrorAction Stop; 'StorSvc ok' } catch { 'StorSvc ERR ' + $_.Exception.Message }; Start-Sleep -Seconds 5; Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=2}; 'discover=' + $r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== E: stat === >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== F: restore === >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
echo uid_test1_done >> %LOG%
