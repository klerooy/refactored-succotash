@echo off
rem Calibrate the per-exit TSC credit directly against the user-mode probe.
rem --hv-tune stops the background controller and forces one credit on every
rem core, so each block below is: set credit -> read the driver's view ->
rem measure what a check actually sees.  credit 0 shows the full unhidden
rem round trip (the intercept the model has to sit above); every +100 credit
rem must lower the probe's per-core minimum by 100.
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_cal.txt"

echo ==== hv cal ==== > "%LOG%"

echo -- driver >> "%LOG%"
RRSpoof.exe driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
ping -n 4 127.0.0.1 >nul

for %%C in (0 100 200 300 400 500 600) do (
    echo. >> "%LOG%"
    echo -- tune %%C >> "%LOG%"
    RRSpoof.exe hv --hv-tune %%C >> "%LOG%" 2>&1
    echo tune_exit=%ERRORLEVEL% >> "%LOG%"
    RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
    _hv_probe.exe >> "%LOG%" 2>&1
)

echo. >> "%LOG%"
echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"

type "%LOG%"
