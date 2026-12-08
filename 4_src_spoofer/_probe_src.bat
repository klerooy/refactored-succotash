@echo off
cd /d "%~dp0"
set LOG=src_probe.txt
echo ==== src probe start ==== > %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== A: Get-PhysicalDisk alone ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber | Format-List" >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== B: Get-Disk alone ==== >> %LOG%
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber | Format-List" >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== C: plain Get-CimInstance MSFT_PhysicalDisk ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber | Format-List" >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== D: modules ==== >> %LOG%
tasklist /m StorageWMI.dll >> %LOG% 2>&1
tasklist /m smphost.dll >> %LOG% 2>&1
tasklist /m storsvc.dll >> %LOG% 2>&1
echo ==== E: storage registry probe ==== >> %LOG%
reg query "HKLM\SYSTEM\CurrentControlSet\Services\disk\Enum" >> %LOG% 2>&1
reg query "HKLM\HARDWARE\DEVICEMAP\Scsi" /s >> %LOG% 2>&1
echo src_probe_done >> %LOG%
