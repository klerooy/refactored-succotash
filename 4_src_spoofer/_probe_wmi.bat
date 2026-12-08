@echo off
cd /d "%~dp0"
set LOG=wmi_probe.txt
echo ==== wmi probe start ==== > %LOG%
echo ==== stat + dump before ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
RRSpoof.exe dump >> %LOG% 2>&1
echo ==== Get-PhysicalDisk (cold WmiPrvSE) ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== restart StorSvc + kill WmiPrvSE ==== >> %LOG%
powershell -NoProfile -Command "Restart-Service StorSvc -Force; Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 3; 'restarted'" >> %LOG% 2>&1
echo ==== Get-PhysicalDisk after ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> %LOG% 2>&1
echo ==== MSFT_PhysicalDisk direct ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== storage descriptor via cim win32 ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber | Format-List" >> %LOG% 2>&1
echo ==== stat + dump after ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
RRSpoof.exe dump >> %LOG% 2>&1
echo ==== wmi probe done ==== >> %LOG%
