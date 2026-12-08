@echo off
cd /d "%~dp0"
set LOG=stage3.txt
echo ==== stage3 start (fresh boot) ==== > %LOG%
echo ==== step 0: status ==== >> %LOG%
RRSpoof.exe status >> %LOG% 2>&1
echo ==== step 1: restore ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
echo ==== step 2: apply disk-only, no pnp, no ram ==== >> %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
echo ==== step 3: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== step 4: dump (gate diagnostics, right after arm) ==== >> %LOG%
RRSpoof.exe dump >> %LOG% 2>&1
echo ==== step 5: diskcheck ==== >> %LOG%
RRSpoof.exe diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%
echo ==== step 5b: raw vs volume property query (C:/D: must match) ==== >> %LOG%
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0_probe_pdo.ps1" >> %LOG% 2>&1
echo ==== step 6: Get-PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,BusType,AdapterSerialNumber | Format-List" >> %LOG% 2>&1
echo wmi_exit=%errorlevel% >> %LOG%
echo ==== step 7: MSFT_PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List" >> %LOG% 2>&1
echo msft_exit=%errorlevel% >> %LOG%
echo ==== step 8: Win32_DiskDrive (raw-disk path) ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber | Format-List" >> %LOG% 2>&1
echo cim_exit=%errorlevel% >> %LOG%
echo ==== step 9: stat + dump final ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
RRSpoof.exe dump >> %LOG% 2>&1
echo stage3_done >> %LOG%
