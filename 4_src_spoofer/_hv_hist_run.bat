@echo off
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_hist.txt"
echo ==== hv histogram ==== > "%LOG%"
echo. >> "%LOG%"
echo -- driver >> "%LOG%"
RRSpoof.exe driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
echo -- bare >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
ping -n 3 127.0.0.1 >nul
echo -- live warm >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- live idle >> "%LOG%"
ping -n 7 127.0.0.1 >nul
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- cal >> "%LOG%"
RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
echo cal_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
echo -- live after cal >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- status >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
echo -- bare again >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"
type "%LOG%"
