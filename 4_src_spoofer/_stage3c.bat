@echo off
cd /d "%~dp0"
set LOG=stage3c.txt
echo ==== stage3c start ==== > %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== A: Get-Disk (partmgr live path) ==== >> %LOG%
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId,Path | Format-List" >> %LOG% 2>&1
echo ==== A: Get-PhysicalDisk (SMP) ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== B: restart StorSvc + smphost, discover ==== >> %LOG%
powershell -NoProfile -Command "try { Restart-Service StorSvc -Force -ErrorAction Stop; 'StorSvc restarted' } catch { 'StorSvc ERR ' + $_.Exception.Message }; Start-Sleep -Seconds 6; try { Restart-Service smphost -Force -ErrorAction Stop; 'smphost restarted' } catch { 'smphost ERR ' + $_.Exception.Message }; Start-Sleep -Seconds 4" >> %LOG% 2>&1
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=2}; 'discover ret=' + $r.ReturnValue" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List; Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== C: restore ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo stage3c_done >> %LOG%
