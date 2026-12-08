@echo off
cd /d "%~dp0"
set LOG=uid_test2.txt
echo ==== uid_test2 start ==== > %LOG%
echo boot: >> %LOG%
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime" >> %LOG% 2>&1
echo ==== spaceport / smphost ==== >> %LOG%
powershell -NoProfile -Command "Get-Service spaceport,smphost,StorSvc -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType | Format-Table -AutoSize | Out-String -Width 90" >> %LOG% 2>&1
echo ==== A: baseline ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion,FruId,AdapterSerialNumber | Format-List" >> %LOG% 2>&1
echo ==== A2: SPACES_PhysicalDisk raw ==== >> %LOG%
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage/Providers_v2 -ClassName SPACES_PhysicalDisk | Select-Object -First 1 | Format-List *" >> %LOG% 2>&1
echo ==== B: ram sweep (journal old-gt-new) ==== >> %LOG%
RRSpoof.exe ram --verbose >> %LOG% 2>&1
echo ram_exit=%errorlevel% >> %LOG%
echo ==== C: after sweep ==== >> %LOG%
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion,FruId | Format-List" >> %LOG% 2>&1
echo ==== D: Discover(2) ==== >> %LOG%
powershell -NoProfile -Command "Import-Module Storage; $p = Get-StorageProvider; $r = Invoke-CimMethod -InputObject $p -MethodName Discover -Arguments @{DiscoveryLevel=2}; 'discover=' + $r.ReturnValue; Start-Sleep -Seconds 2; Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,FirmwareVersion,FruId | Format-List" >> %LOG% 2>&1
echo ==== E: stat ==== >> %LOG%
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== F: dump tail ==== >> %LOG%
RRSpoof.exe dump >> %LOG% 2>&1
echo uid_test2_done >> %LOG%
type %LOG%
