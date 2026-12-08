@echo off
cd /d "%~dp0"
set LOG=stage4.txt
echo ==== stage4 start (pool sweep only, hook disarmed) ==== > %LOG%
echo ==== step 1: restore ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
echo ==== step 2: apply registry-only-in-kernel, no hook, no ram ==== >> %LOG%
RRSpoof.exe apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-hook --no-ram >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
echo ==== step 3: ram sweep (OP_DISK_RAM only) ==== >> %LOG%
RRSpoof.exe ram --verbose >> %LOG% 2>&1
echo ram_exit=%errorlevel% >> %LOG%
echo ==== step 4: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== step 5: disk check while sweep is live ==== >> %LOG%
RRSpoof.exe diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%
echo ==== step 6: wmi while sweep is live ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo wmi_exit=%errorlevel% >> %LOG%
echo ==== step 7: stat after wmi ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== step 8: restore (revert pool + registry) ==== >> %LOG%
RRSpoof.exe restore --force >> %LOG% 2>&1
echo restore2_exit=%errorlevel% >> %LOG%
echo ==== step 9: post-restore stat + wmi ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,SerialNumber | Format-List" >> %LOG% 2>&1
echo stage4_done >> %LOG%
