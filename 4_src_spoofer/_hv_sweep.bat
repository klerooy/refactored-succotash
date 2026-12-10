@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
set "LOG=%~dp0hv_sweep.txt"
echo ==== hv target sweep ==== > "%LOG%"
echo. >> "%LOG%"
for %%T in (108 112 116 120) do (
    set "HV_TGT=%%T"
    echo --- target=%%T --- >> "%LOG%"
    set "HV_TGT=%%T"
    RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
    RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
    RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
    echo cal_exit=!ERRORLEVEL! >> "%LOG%"
    echo probe >> "%LOG%"
    _hv_probe.exe >> "%LOG%" 2>&1
    echo hist >> "%LOG%"
    _hv_hist.exe 1500 >> "%LOG%" 2>&1
    echo. >> "%LOG%"
)
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo sweep_done >> "%LOG%"
