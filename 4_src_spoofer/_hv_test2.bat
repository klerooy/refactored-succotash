@echo off
rem _hv_test2.bat - with the resident image loaded and nothing virtualized:
rem run the sandbox/shape selftest, then a second start/stop cycle.
setlocal EnableExtensions
cd /d "%~dp0"
set "RR=RRSpoof.exe"
set "LOG=hv_test2.txt"

net session >nul 2>&1
if errorlevel 1 (
    echo ==== hv test2: NOT ELEVATED %DATE% %TIME% ==== > "%LOG%" 2>&1
    type "%LOG%"
    exit /b 1
)

echo ==== hv test2 %DATE% %TIME% ==== > "%LOG%" 2>&1

echo ==== selftest + shape probe (idle) ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-test >> "%LOG%" 2>&1
echo test_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== status after selftest ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status1_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== second live start ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== status while guest ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status2_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== second live stop ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%errorlevel% >> "%LOG%" 2>&1

echo ==== status after stop ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status3_exit=%errorlevel% >> "%LOG%" 2>&1

echo test2_done >> "%LOG%" 2>&1
type "%LOG%"
exit /b 0
