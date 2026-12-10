@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
set "LOG=%~dp0hv_sweep2.txt"
echo ==== hv target sweep (double cal) ==== > "%LOG%"
echo. >> "%LOG%"
for %%T in (111 116 111 116) do (
    set "HV_TGT=%%T"
    echo --- target=%%T --- >> "%LOG%"
    RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
    RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
    echo settle >> "%LOG%"
    RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
    echo settle_exit=!ERRORLEVEL! >> "%LOG%"
    echo measure >> "%LOG%"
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
