@echo off
rem Elevated stealth verification: baseline with the hypervisor stopped, then
rem the live measurements.  Tuning is a separate step so the residual printed
rem here can be fed to:  _hv_tune.bat <cycles>
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_stealth.txt"

echo ==== hv stealth ==== > "%LOG%"
echo. >> "%LOG%"

echo -- driver >> "%LOG%"
RRSpoof.exe driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- baseline (hypervisor stopped) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

rem Let the calibrator take its anchor and rescale once before the live probe.
ping -n 3 127.0.0.1 >nul

echo -- live, credit as configured >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- live, repeat (stability) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

rem Six more seconds: the cores drop back to the base clock once the probe
rem stops, which is exactly the state a later check will measure in.
ping -n 7 127.0.0.1 >nul

echo -- live, after 6 s idle (clock settled) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- status >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo status_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- after stop (identity restored) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1

type "%LOG%"
