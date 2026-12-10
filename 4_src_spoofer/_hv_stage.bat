@echo off
rem Two-phase validation after a reboot.
rem
rem Phase 1 loads the image in PARK mode.  In that mode the service key is
rem kept, so `park` can unload it: if the scheme is wrong we can rebuild and
rem reload without another restart.  It then runs the calibration and two
rem probes (hot, then after 6 s idle) - the idle probe is the real test, because
rem that is when the cores sit at the base clock and the fixed-credit build read
rem 340 there.
rem
rem Phase 2 parks the image and runs the full acceptance, which loads it the
rem way it is meant to run (--no-park: nothing left in the registry).
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_stage.txt"

echo ==== stage: park-mode validation and full acceptance ==== > "%LOG%"
echo. >> "%LOG%"

echo -- driver (park mode, unloadable) >> "%LOG%"
RRSpoof.exe driver --park >> "%LOG%" 2>&1
set "drv_exit=%ERRORLEVEL%"
echo driver_exit=%drv_exit% >> "%LOG%"
if not "%drv_exit%"=="0" (
    echo. >> "%LOG%"
    echo ABORT: the image could not be loaded.  If it says a stale image is >> "%LOG%"
    echo        resident, Restart ^(not Shut down^) and run this again. >> "%LOG%"
    echo. >> "%LOG%"
    type "%LOG%"
    exit /b 1
)
echo. >> "%LOG%"

echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- bare >> "%LOG%"
RRSpoof.exe hv --hv-bare >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
ping -n 3 127.0.0.1 >nul
echo. >> "%LOG%"

echo -- calibration >> "%LOG%"
RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
set "cal_exit=%ERRORLEVEL%"
echo cal_exit=%cal_exit% >> "%LOG%"
echo. >> "%LOG%"

echo -- probe (hot) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

ping -n 7 127.0.0.1 >nul

echo -- probe (after 6 s idle: cores at the base clock) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- status >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- park (must unload the image) >> "%LOG%"
RRSpoof.exe park >> "%LOG%" 2>&1
set "park_exit=%ERRORLEVEL%"
echo park_exit=%park_exit% >> "%LOG%"
if not "%park_exit%"=="0" (
    echo. >> "%LOG%"
    echo ABORT: park failed, so the full acceptance would run the parked image. >> "%LOG%"
    echo        Read the park line above. >> "%LOG%"
    echo. >> "%LOG%"
    type "%LOG%"
    exit /b 1
)
echo. >> "%LOG%"

echo -- full acceptance on a clean --no-park load >> "%LOG%"
if not "%cal_exit%"=="0" (
    echo     skipped: phase 1 calibration failed, image already parked >> "%LOG%"
) else if exist "%~dp0_full.flag" (
    call "%~dp0_hv_final.bat"
) else (
    echo     skipped: create _full.flag next to this script to run it >> "%LOG%"
)

type "%LOG%"
