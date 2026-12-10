@echo off
rem Diagnostic: freeze one credit on every processor (--hv-tune stops the
rem rescale controller) and probe three times.  If the visible cost is stable
rem per core, the rescale was the source of the 300-tick excursions; if the
rem slow set moves between probes, S itself moves with the clock.
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_freeze.txt"

echo ==== hv freeze ==== > "%LOG%"
echo. >> "%LOG%"

echo -- driver >> "%LOG%"
RRSpoof.exe driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

ping -n 3 127.0.0.1 >nul

echo -- tune 838 (freezes the controller) >> "%LOG%"
RRSpoof.exe hv --hv-tune 838 >> "%LOG%" 2>&1
echo tune_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- probe 1 >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

ping -n 3 127.0.0.1 >nul

echo -- probe 2 >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

ping -n 4 127.0.0.1 >nul

echo -- probe 3 >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- status >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo status_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"

type "%LOG%"
