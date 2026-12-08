@echo off
cd /d "%~dp0"
set LOG=cache3.txt
echo ==== cache3 start ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== state A: armed, provider cache should hold the spoofed id ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== disarm (restore --force) ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
echo ==== kick UpdateHostStorageCache, watch every 2s ==== >> %LOG%
powershell -NoProfile -Command "$r = Invoke-CimMethod -Namespace root/Microsoft/Windows/Storage -ClassName PS_StorageCmdlets -MethodName UpdateHostStorageCache; 'ret=' + $r.ReturnValue; for ($i=0; $i -lt 10; $i++) { Start-Sleep -Seconds 2; $d = Get-PhysicalDisk | Select-Object -First 1; 't=' + (($i+1)*2) + 's serial=' + $d.SerialNumber }" >> %LOG% 2>&1
echo ==== re-arm disk-only ==== >> %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
echo ==== kick again, watch every 2s ==== >> %LOG%
powershell -NoProfile -Command "$r = Invoke-CimMethod -Namespace root/Microsoft/Windows/Storage -ClassName PS_StorageCmdlets -MethodName UpdateHostStorageCache; 'ret=' + $r.ReturnValue; for ($i=0; $i -lt 10; $i++) { Start-Sleep -Seconds 2; $d = Get-PhysicalDisk | Select-Object -First 1; 't=' + (($i+1)*2) + 's serial=' + $d.SerialNumber }" >> %LOG% 2>&1
echo ==== final stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo cache3_done >> %LOG%
