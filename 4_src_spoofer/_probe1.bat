@echo off
setlocal
set OUT=%~dp0_probe1.txt
cd /d "%~dp0"
set Q=powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber | Format-List"

echo === boot / driver === > "%OUT%"
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime" >> "%OUT%" 2>&1
RRSpoof.exe stat >> "%OUT%" 2>&1

echo === apply === >> "%OUT%"
RRSpoof.exe apply --no-park >> "%OUT%" 2>&1

echo === stat after apply === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1

echo === q1 Get-PhysicalDisk === >> "%OUT%"
%Q% >> "%OUT%" 2>&1

echo === stat after q1 === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1

echo === q2 MSFT_Disk === >> "%OUT%"
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_Disk | Select-Object Number,UniqueId,SerialNumber,Model,FirmwareVersion | Format-List" >> "%OUT%" 2>&1

echo === stat after q2 === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1

echo === q3 diskprobe === >> "%OUT%"
RRSpoof.exe diskprobe >> "%OUT%" 2>&1

echo === stat after q3 === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1

echo === done === >> "%OUT%"
