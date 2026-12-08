@echo off
cd /d "%~dp0"
set LOG=stage2.txt
echo ==== stage2 start ==== > %LOG%
echo ==== step 1: restore ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
echo ==== step 2: apply disk-only, no pnp, no ram ==== >> %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
echo ==== step 3: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== step 4: diskcheck ==== >> %LOG%
RRSpoof.exe diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%
echo ==== step 5: Get-PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,BusType | Format-List" >> %LOG% 2>&1
echo wmi_exit=%errorlevel% >> %LOG%
echo ==== step 6: MSFT_PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List" >> %LOG% 2>&1
echo msft_exit=%errorlevel% >> %LOG%
echo ==== step 7: stat after wmi ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo stage2_done >> %LOG%
