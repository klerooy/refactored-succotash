@echo off
rem Fixed-credit stability test: the calibration thread is stopped by
rem --hv-tune, every core gets the same credit, and the same ring-3 probe runs
rem three times in a row.  A price that moves here is not a controller bug - it
rem is the core changing state under a constant credit.
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_tune.txt"

echo ==== hv tune probe ==== > "%LOG%"
echo. >> "%LOG%"

RRSpoof.exe driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%ERRORLEVEL% >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
ping -n 3 127.0.0.1 >nul

for %%C in (600 700 800 900 1000 1100) do (
  echo -- tune %%C >> "%LOG%"
  RRSpoof.exe hv --hv-tune %%C >> "%LOG%" 2>&1
  _hv_probe.exe >> "%LOG%" 2>&1
  _hv_probe.exe >> "%LOG%" 2>&1
  _hv_probe.exe >> "%LOG%" 2>&1
  echo. >> "%LOG%"
)

echo -- status >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
type "%LOG%"
