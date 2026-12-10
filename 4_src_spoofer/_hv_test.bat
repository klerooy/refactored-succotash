@echo off
rem _hv_test.bat - B1 AMD SVM sandbox test (probe + VMRUN self-test).
rem Run elevated (right-click -> Run as administrator).
setlocal EnableExtensions
cd /d "%~dp0"
set "RR=RRSpoof.exe"
set "LOG=hv_test.txt"
net session >nul 2>&1
if errorlevel 1 (
    echo ==== HV test: NOT ELEVATED %DATE% %TIME% ==== > "%LOG%" 2>&1
    type "%LOG%"
    exit /b 1
)
echo ==== HV B1 test %DATE% %TIME% ==== > "%LOG%" 2>&1
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; (Get-CimInstance Win32_Processor | Select-Object -First 1).Name" >> "%LOG%" 2>&1
echo ==== status before ==== >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
echo ==== revert active journals (RAM patches die with the reboot) ==== >> "%LOG%" 2>&1
"%RR%" restore --force >> "%LOG%" 2>&1
echo restore_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== load image (no park, keep resident) ==== >> "%LOG%" 2>&1
"%RR%" driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== hv probe (CPUID/VM_CR/EFER, no VMRUN) ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-probe >> "%LOG%" 2>&1
echo probe_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== hv sandbox (VMRUN, CPUID, HLT) ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-test >> "%LOG%" 2>&1
echo test_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== status after (image stays resident for B2) ==== >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
echo hv_test_done >> "%LOG%" 2>&1
type "%LOG%"
exit /b 0
