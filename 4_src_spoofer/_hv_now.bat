@echo off
rem Acceptance against the image that is ALREADY resident (this boot cannot
rem load another one).  Same steps as _hv_final.bat minus the driver step.
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_now.txt"

echo ==== hv now (resident image, no driver step) ==== > "%LOG%"
echo. >> "%LOG%"

echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- bare-metal per-processor CPUID cost >> "%LOG%"
RRSpoof.exe hv --hv-bare >> "%LOG%" 2>&1
echo bare_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- bare probe >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
ping -n 3 127.0.0.1 >nul
echo. >> "%LOG%"

echo -- calibration (per-core hot pass, then per-core base pass) >> "%LOG%"
RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
echo cal_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- live, calibrated (idle state) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- live, repeat (stability) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

ping -n 7 127.0.0.1 >nul

echo -- live, after 6 s idle >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- live histogram (2000 samples per processor) >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- status >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo status_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- after stop (identity restored, bare numbers) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- msr emulation regression >> "%LOG%"
call "%~dp0_hv_msr.bat" >> "%LOG%" 2>&1
echo msr_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- selftest and second start/stop cycle >> "%LOG%"
call "%~dp0_hv_test2.bat" >> "%LOG%" 2>&1
echo test2_exit=%ERRORLEVEL% >> "%LOG%"

type "%LOG%"
