@echo off
rem Calibrate the stealth TSC credit without another reboot.  Start the live
rem hypervisor (no-op if already up), apply the credit from %1, measure, stop.
rem residual = live cpuid_avg - baseline cpuid_avg from _hv_stealth.bat.
setlocal
cd /d "%~dp0"
set "C=%~1"
if "%C%"=="" set "C=0"
set "LOG=%~dp0hv_tune.txt"

echo ==== hv tune credit=%C% ==== > "%LOG%"
echo. >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
RRSpoof.exe hv --hv-tune %C% >> "%LOG%" 2>&1
echo tune_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo. >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"

type "%LOG%"
