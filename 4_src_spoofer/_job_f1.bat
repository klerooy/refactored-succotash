@echo off
rem _job_f1.bat - F1 isolation on a clean boot: Boot0000 detour only.
rem Run elevated (right-click -> Run as administrator).  Reboot afterwards.
setlocal
cd /d "%~dp0"
set "RR=RRSpoof.exe"
set "LOG=job_f1.txt"
net session >nul 2>&1
if errorlevel 1 (
    echo ==== F1 isolation: NOT ELEVATED %DATE% %TIME% ==== > "%LOG%"
    exit /b 1
)
echo ==== F1 isolation (Boot0000 only) %DATE% %TIME% ==== > "%LOG%" 2>&1
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime" >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1

echo ==== clear pending journals ==== >> "%LOG%" 2>&1
"%RR%" restore --force >> "%LOG%" 2>&1
echo restore_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== boot-only apply (detour arm + user/kernel read) ==== >> "%LOG%" 2>&1
"%RR%" apply --boot --verbose >> "%LOG%" 2>&1
echo apply_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== verify (probe + driver-side Boot0000 read) ==== >> "%LOG%" 2>&1
"%RR%" verify --boot --verbose >> "%LOG%" 2>&1
echo verify_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== status while armed ==== >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1

echo ==== disarm and remove the boot journal ==== >> "%LOG%" 2>&1
"%RR%" restore --force >> "%LOG%" 2>&1
echo restore_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== status after ==== >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
echo f1_done - reboot before any other test >> "%LOG%" 2>&1
exit /b 0
