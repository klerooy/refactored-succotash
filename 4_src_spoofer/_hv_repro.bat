@echo off
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_repro.txt"
echo ==== hv repro: start, cal, probe, hist ==== > "%LOG%"
echo. >> "%LOG%"
echo -- status before >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- stop (park the live threads) >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
echo -- cal >> "%LOG%"
RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
echo cal_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
echo -- probe (hot) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- probe (repeat) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- idle 6 s >> "%LOG%"
ping -n 7 127.0.0.1 >nul
echo -- probe (after idle) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- hist >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- status after >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
