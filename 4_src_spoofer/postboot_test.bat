@echo off
setlocal
cd /d "%~dp0"
set EXE=%~dp0RRSpoof.exe
set OUT=%~dp0postboot.txt

> "%OUT%" echo === machine ===
>> "%OUT%" powershell -NoProfile -Command "Get-CimInstance Win32_OperatingSystem | Select-Object LastBootUpTime,Version | Format-List"
>> "%OUT%" echo === C1 diskprobe (pre-apply, must be real) ===
"%EXE%" diskprobe >> "%OUT%" 2>&1
>> "%OUT%" echo === restore prior journal (registry -> real) ===
"%EXE%" restore --force --verbose >> "%OUT%" 2>&1
>> "%OUT%" echo === status after restore ===
"%EXE%" status >> "%OUT%" 2>&1
>> "%OUT%" echo === C2 diskprobe after restore ===
"%EXE%" diskprobe >> "%OUT%" 2>&1
>> "%OUT%" echo === C3 apply (disk only, resident image, no RAM sweep) ===
rem --no-ram: with the IOCTL hook armed every descriptor reply is rewritten in
rem transit, so the pool sweep is redundant for the disk vector.  The sweep
rem also patches live classpnp/storport buffers; the one run that combined it
rem with the hook was followed by a system-wide stall, so keep it off here.
"%EXE%" apply --new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram >> "%OUT%" 2>&1
>> "%OUT%" echo === C4 diskcheck (pass/fail, every ring-0 path) ===
"%EXE%" diskcheck >> "%OUT%" 2>&1
>> "%OUT%" echo === C5 diskprobe after apply ===
"%EXE%" diskprobe >> "%OUT%" 2>&1
>> "%OUT%" echo === C6 stat (armed / planted / patches / completions) ===
"%EXE%" stat >> "%OUT%" 2>&1
>> "%OUT%" echo === C7 dump (captured reply) ===
"%EXE%" dump >> "%OUT%" 2>&1
>> "%OUT%" echo === C8 verify ===
"%EXE%" verify >> "%OUT%" 2>&1
>> "%OUT%" echo === C9 preflight ===
"%EXE%" preflight >> "%OUT%" 2>&1
>> "%OUT%" echo === consistency ===
"%EXE%" consistency >> "%OUT%" 2>&1
>> "%OUT%" echo === Get-PhysicalDisk / MSFT_PhysicalDisk ===
>> "%OUT%" powershell -NoProfile -Command "Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId,AdapterSerialNumber,BusType | Format-List; Get-CimInstance -Namespace root\Microsoft\Windows\Storage MSFT_PhysicalDisk | Select-Object DeviceId,FriendlyName,SerialNumber,UniqueId | Format-List" >> "%OUT%" 2>&1
>> "%OUT%" echo === done ===

type "%OUT%"
echo.
echo Full log: %OUT%
