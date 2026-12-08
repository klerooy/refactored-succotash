@echo off
setlocal
set OUT=%~dp0_q1.txt
cd /d "%~dp0"
set Q=powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | Select-Object DeviceId,SerialNumber,UniqueId,FriendlyName,AdapterSerialNumber | Format-List"
set D=powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_Disk | Select-Object Number,SerialNumber,UniqueId,Model | Format-List"

echo === stat A === > "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1
echo === q1 all physical disks === >> "%OUT%"
%Q% >> "%OUT%" 2>&1
echo === stat B (delta from q1) === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1
echo === q2 single disk id=1 === >> "%OUT%"
powershell -NoProfile -Command "Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk -Filter \"DeviceId='1'\" | Select-Object DeviceId,SerialNumber,UniqueId,AdapterSerialNumber | Format-List" >> "%OUT%" 2>&1
echo === stat C (delta from q2) === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1
echo === restart StorSvc + smphost === >> "%OUT%"
powershell -NoProfile -Command "Stop-Service StorSvc -Force -ErrorAction SilentlyContinue; Stop-Service smphost -Force -ErrorAction SilentlyContinue; Start-Sleep 2; Start-Service smphost -ErrorAction SilentlyContinue; Start-Service StorSvc -ErrorAction SilentlyContinue; Start-Sleep 4" >> "%OUT%" 2>&1
echo === stat D (delta from restart) === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1
echo === q3 after restart === >> "%OUT%"
%Q% >> "%OUT%" 2>&1
echo === stat E (delta from q3) === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1
echo === q4 MSFT_Disk === >> "%OUT%"
%D% >> "%OUT%" 2>&1
echo === stat F === >> "%OUT%"
RRSpoof.exe stat >> "%OUT%" 2>&1
echo === done === >> "%OUT%"
