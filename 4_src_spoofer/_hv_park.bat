@echo off
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_park.txt"
echo ==== hv park probe ==== > "%LOG%"
RRSpoof.exe park >> "%LOG%" 2>&1
echo park_exit=%ERRORLEVEL% >> "%LOG%"
RRSpoof.exe driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%ERRORLEVEL% >> "%LOG%"
type "%LOG%"
