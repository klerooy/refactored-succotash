@echo off
cd /d "%~dp0"
set LOG=job.txt
set FLAGS=--new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --pnp
echo ==== apply disk+pnp only ==== >> %LOG% 2>&1
RRSpoof.exe apply %FLAGS% >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG% 2>&1
echo ==== diskcheck ==== >> %LOG% 2>&1
RRSpoof.exe diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG% 2>&1
echo ==== stat ==== >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== WMI before cache refresh ==== >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List" >> %LOG% 2>&1
echo ==== Update-StorageProviderCache Full ==== >> %LOG% 2>&1
powershell -NoProfile -Command "Update-StorageProviderCache -DiscoveryLevel Full -ErrorAction Continue" >> %LOG% 2>&1
echo refresh_exit=%errorlevel% >> %LOG% 2>&1
timeout /t 5 /nobreak >nul
echo ==== WMI after cache refresh ==== >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List" >> %LOG% 2>&1
echo ==== MSFT_PhysicalDisk after refresh ==== >> %LOG% 2>&1
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== Get-Disk after refresh ==== >> %LOG% 2>&1
powershell -NoProfile -Command "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== stat final ==== >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
