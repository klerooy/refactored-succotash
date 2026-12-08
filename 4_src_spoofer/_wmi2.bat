@echo off
setlocal
set OUT=%~dp0wmi2.txt
set Q=powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List"

echo === A before === > "%OUT%"
%Q% >> "%OUT%" 2>&1

echo === B after WmiPrvSE kill === >> "%OUT%"
powershell -NoProfile -Command "Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force" >> "%OUT%" 2>&1
powershell -NoProfile -Command "Start-Sleep -Seconds 3" >> "%OUT%" 2>&1
%Q% >> "%OUT%" 2>&1

echo === C after StorSvc/smphost restart === >> "%OUT%"
powershell -NoProfile -Command "Stop-Service StorSvc -Force -ErrorAction SilentlyContinue; Stop-Service smphost -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2; Start-Service smphost -ErrorAction SilentlyContinue; Start-Service StorSvc -ErrorAction SilentlyContinue; Start-Sleep -Seconds 4" >> "%OUT%" 2>&1
%Q% >> "%OUT%" 2>&1

echo === D after Winmgmt restart === >> "%OUT%"
powershell -NoProfile -Command "Restart-Service Winmgmt -Force; Start-Sleep -Seconds 5" >> "%OUT%" 2>&1
%Q% >> "%OUT%" 2>&1

echo === E Get-PhysicalDisk plain === >> "%OUT%"
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List" >> "%OUT%" 2>&1

echo done >> "%OUT%"
