@echo off
echo --- before ---
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List"
echo --- restart smphost/StorSvc ---
powershell -NoProfile -Command "Restart-Service smphost -Force; Restart-Service StorSvc -Force; Start-Sleep -Seconds 4"
echo --- after ---
powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List"
