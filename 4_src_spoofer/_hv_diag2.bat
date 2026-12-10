@echo off
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_diag.txt"
echo ==== hv histogram burst diagnostic (2) ==== > "%LOG%"
echo. >> "%LOG%"
echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
ping -n 3 127.0.0.1 >nul
echo -- neutral credit >> "%LOG%"
RRSpoof.exe hv --hv-tune 850 >> "%LOG%" 2>&1
echo tune_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
echo -- cal >> "%LOG%"
RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
echo cal_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
echo -- hist after cal >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- bursts after cal >> "%LOG%"
_hv_hist2.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- status >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- idle 6 s >> "%LOG%"
ping -n 7 127.0.0.1 >nul
echo -- bursts idle >> "%LOG%"
_hv_hist2.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- status 2 >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
