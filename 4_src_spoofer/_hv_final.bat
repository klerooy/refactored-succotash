@echo off
rem Acceptance run for the stealth step: capture the bare-metal CPUID cost per
rem processor, start the hypervisor, then let the user-mode calibration centre
rem every core on that figure.  A core that still misses is a calibration bug,
rem not a probe artefact: the same RDTSC/CPUID/RDTSC pair is timed on both
rem sides, in the same ring, on the same processor.
setlocal
cd /d "%~dp0"
set "LOG=%~dp0hv_final.txt"

echo ==== hv final ==== > "%LOG%"
echo. >> "%LOG%"

echo -- driver >> "%LOG%"
RRSpoof.exe driver --no-park >> "%LOG%" 2>&1
set "drv_exit=%ERRORLEVEL%"
echo driver_exit=%drv_exit% >> "%LOG%"
if not "%drv_exit%"=="0" (
    echo. >> "%LOG%"
    echo ABORT: the driver step failed - nothing else ran, so the log would be >> "%LOG%"
    echo        meaningless.  Read the driver line above: either this prompt is >> "%LOG%"
    echo        not elevated, or a kernel image from an earlier boot is resident. >> "%LOG%"
    echo        A resident image cannot be replaced - Restart ^(not Shut down^), >> "%LOG%"
    echo        then run this script again. >> "%LOG%"
    echo. >> "%LOG%"
    type "%LOG%"
    exit /b 1
)
echo. >> "%LOG%"

echo -- stop (make sure nothing is guest) >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- bare-metal per-processor CPUID cost >> "%LOG%"
RRSpoof.exe hv --hv-bare >> "%LOG%" 2>&1
echo bare_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- bare probe >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- start >> "%LOG%"
RRSpoof.exe hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

rem Let the one-shot sweep run before the user-mode calibration takes over.
ping -n 3 127.0.0.1 >nul

echo -- user-mode calibration >> "%LOG%"
RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
echo cal_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- live, calibrated >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- live, repeat (stability) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

rem Six more seconds: the cores drop back to the base clock once the probe
rem stops, which is exactly the state a later check will measure in.  The
rem second calibration must be a no-op: a locked core is never rescaled, so
rem a credit that held at boost holds at the base clock too.
ping -n 7 127.0.0.1 >nul

echo -- live, after 6 s idle (clock settled) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- live histogram (2000 samples per processor) >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- calibration again (must already be centred) >> "%LOG%"
RRSpoof.exe hv --hv-cal >> "%LOG%" 2>&1
echo cal2_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- status >> "%LOG%"
RRSpoof.exe hv --hv-status >> "%LOG%" 2>&1
echo status_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- stop >> "%LOG%"
RRSpoof.exe hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- after stop (identity restored) >> "%LOG%"
_hv_probe.exe >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- bare histogram (same shape, hypervisor stopped) >> "%LOG%"
_hv_hist.exe 2000 >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo -- msr emulation regression >> "%LOG%"
call "%~dp0_hv_msr.bat" >> "%LOG%" 2>&1
echo msr_exit=%ERRORLEVEL% >> "%LOG%"
echo. >> "%LOG%"

echo -- selftest and second start/stop cycle >> "%LOG%"
call "%~dp0_hv_test2.bat" >> "%LOG%" 2>&1
echo test2_exit=%ERRORLEVEL% >> "%LOG%"

type "%LOG%"
