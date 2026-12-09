@echo off
rem _postboot2.bat - two-stage continuation after the stale-image reboot.
rem Stage 1 (no stage2.flag): restore the old journals, run the F2 isolation
rem probe, apply the full identity, prove the reboot gate, then restart.
rem Stage 2 (stage2.flag): cycle (restore + apply + preflight) on the fresh
rem boot and leave C10_READY.txt when preflight says READY.
setlocal
cd /d "%~dp0"
set "RR=RRSpoof.exe"
set "FLAG=stage2.flag"
if exist stage1_failed.flag (
    echo ==== postboot: stage 1 previously failed, not retrying ==== >> postboot_stage1.txt
    exit /b 1
)
if exist stage2.flag goto after_guard
if exist postboot_stage1.txt (
    echo ==== postboot: a previous stage 1 did not finish; disabling to avoid a loop ==== >> postboot_stage1.txt
    schtasks /change /tn RRSpoofPostBoot /disable >> postboot_stage1.txt 2>&1
    exit /b 1
)
:after_guard
net session >nul 2>&1
if errorlevel 1 (
    echo ==== postboot: NOT ELEVATED %DATE% %TIME% ==== >> postboot_fail.txt
    schtasks /change /tn RRSpoofPostBoot /disable >> postboot_fail.txt 2>&1
    exit /b 1
)
if exist "%FLAG%" goto stage2

rem Give the shell, storage services and the NVIDIA driver time to come up.
for /L %%i in (1,1,15) do ping -n 2 127.0.0.1 >nul

set "LOG=postboot_stage1.txt"
echo ==== stage 1 %DATE% %TIME% ==== > "%LOG%" 2>&1
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime" >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1

echo ==== stage 1: restore the journals from the previous boot ==== >> "%LOG%" 2>&1
"%RR%" restore --force --verbose >> "%LOG%" 2>&1
echo restore_exit=%errorlevel% >> "%LOG%" 2>&1
if errorlevel 1 goto fail

echo ==== stage 1: F2 isolation (GPU UUID control hook only) ==== >> "%LOG%" 2>&1
"%RR%" gpuuid >> "%LOG%" 2>&1
echo gpuuid_exit=%errorlevel% >> "%LOG%" 2>&1
"%RR%" nvdump >> "%LOG%" 2>&1
"%RR%" stat >> "%LOG%" 2>&1

echo ==== stage 1: full apply with a fresh identity ==== >> "%LOG%" 2>&1
"%RR%" apply --new-id --no-park --verbose >> "%LOG%" 2>&1
echo apply_exit=%errorlevel% >> "%LOG%" 2>&1
if errorlevel 1 goto fail
"%RR%" status >> "%LOG%" 2>&1

echo ==== stage 1: F3 proofs (gate blocks launch, residual clean) ==== >> "%LOG%" 2>&1
"%RR%" preflight >> "%LOG%" 2>&1
echo preflight_same_boot_exit=%errorlevel% >> "%LOG%" 2>&1
"%RR%" residual >> "%LOG%" 2>&1
echo residual_exit=%errorlevel% >> "%LOG%" 2>&1

if not exist "%ProgramData%\RRSpoof\reboot.dat" (
    echo ERR: apply did not leave a reboot gate >> "%LOG%" 2>&1
    goto fail
)
echo stage2> "%FLAG%"
echo ==== stage 1 complete; rebooting for stage 2 ==== >> "%LOG%" 2>&1
shutdown.exe /r /t 15 /c "RRSpoof: second reboot to activate the applied identity"
exit /b 0

:stage2
if exist postboot_stage2.txt (
    echo ==== postboot: a previous stage 2 did not finish; disabling to avoid a loop ==== >> postboot_stage2.txt
    schtasks /change /tn RRSpoofPostBoot /disable >> postboot_stage2.txt 2>&1
    exit /b 1
)
for /L %%i in (1,1,15) do ping -n 2 127.0.0.1 >nul
set "LOG=postboot_stage2.txt"
echo ==== stage 2 %DATE% %TIME% ==== > "%LOG%" 2>&1
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime" >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
echo ==== stage 2: cycle (restore, same identity, preflight) ==== >> "%LOG%" 2>&1
"%RR%" cycle --no-park --verbose >> "%LOG%" 2>&1
echo cycle_exit=%errorlevel% >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
if errorlevel 1 goto fail
echo READY> C10_READY.txt
schtasks /delete /tn RRSpoofPostBoot /f >> "%LOG%" 2>&1
exit /b 0

:fail
echo ==== STAGE FAILED %DATE% %TIME% ==== >> "%LOG%" 2>&1
echo failed> stage1_failed.flag
schtasks /change /tn RRSpoofPostBoot /disable >> "%LOG%" 2>&1
exit /b 1
