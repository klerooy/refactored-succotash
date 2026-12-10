@echo off
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_diag.txt"
echo ==== hv two-pass diagnostic ==== > "%LOG%"
echo. >> "%LOG%"
echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
ping -n 3 127.0.0.1 >nul
echo -- base credit (idle state) >> "%LOG%"
RRSpoof.exe hv --hv-tune 1122 >> "%LOG%" 2>&1
echo tune_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
_hv_hist3.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- boost credit >> "%LOG%"
RRSpoof.exe hv --hv-tune 883 >> "%LOG%" 2>&1
echo tune_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
_hv_hist3.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
