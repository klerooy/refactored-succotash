@echo off
rem _hv_msr.bat - fresh-boot MSR emulation check: load the image, start the
rem live hypervisor, read EFER/VM_CR from inside the guest, stop again.
setlocal EnableExtensions
cd /d "%~dp0"
set "RR=RRSpoof.exe"
set "LOG=hv_msr.txt"

net session >nul 2>&1
if errorlevel 1 (
    echo ==== hv msr: NOT ELEVATED %DATE% %TIME% ==== > "%LOG%" 2>&1
    type "%LOG%"
    exit /b 1
)

echo ==== hv msr probe %DATE% %TIME% ==== > "%LOG%" 2>&1
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime" >> "%LOG%" 2>&1

echo ==== load image (keep resident) ==== >> "%LOG%" 2>&1
"%RR%" driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== hv start ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== status while guest ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status1_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== probe while guest ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-probe >> "%LOG%" 2>&1
echo probe_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== status while guest (again) ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status2_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== selftest while live (must refuse) ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-test >> "%LOG%" 2>&1
echo test_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== hv stop ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== status after stop ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status3_exit=%errorlevel% >> "%LOG%" 2>&1

echo msr_done >> "%LOG%" 2>&1
type "%LOG%"
exit /b 0
