@echo off
rem Map credit -> guest-visible CPUID cost with the resident image.  --hv-tune
rem freezes the background calibrator and forces one credit on every core, so
rem each probe below shows what a check would measure at that credit.
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_map.txt"

echo ==== hv credit map ==== > "%LOG%"

echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
ping -n 4 127.0.0.1 >nul

for %%C in (2000 1800 1600 1400 1200 1000 800) do (
    echo. >> "%LOG%"
    echo -- tune %%C >> "%LOG%"
    RRSpoof.exe hv --hv-tune %%C >> "%LOG%" 2>&1
    echo tune_exit=%ERRORLEVEL% >> "%LOG%"
    _hv_probe.exe >> "%LOG%" 2>&1
)

echo. >> "%LOG%"
echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"

type "%LOG%"
