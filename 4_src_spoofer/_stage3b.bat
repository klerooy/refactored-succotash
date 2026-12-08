@echo off
cd /d "%~dp0"
set LOG=stage3b.txt
echo ==== stage3b start ==== > %LOG%
RRSpoof.exe status >> %LOG% 2>&1
echo ==== restore ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo ==== apply disk-only ==== >> %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== live props 2/3 (NAA must be fake) ==== >> %LOG%
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0_probe_wwn2.ps1" >> %LOG% 2>&1
echo ==== A: Get-PhysicalDisk after discover ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== B: restart smphost ==== >> %LOG%
powershell -NoProfile -Command "Restart-Service smphost -Force -ErrorAction Stop; Start-Sleep -Seconds 4; 'smphost restarted'" >> %LOG% 2>&1
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=2}; 'discover ret=' + $r.ReturnValue" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== C: UpdateHostStorageCache + discover ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; try { Update-HostStorageCache -ErrorAction Stop; 'host cache updated' } catch { 'host cache ERR ' + $_.Exception.Message }; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=2}; 'discover ret=' + $r.ReturnValue" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== D: restore and confirm real values return ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo stage3b_done >> %LOG%
