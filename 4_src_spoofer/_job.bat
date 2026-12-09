@echo off
rem _job.bat - F2 isolation on a clean boot.  No reboot, no scheduled task.
rem Run elevated (right-click -> Run as administrator).
setlocal
cd /d "%~dp0"
set "RR=RRSpoof.exe"
set "LOG=job_f2.txt"
net session >nul 2>&1
if errorlevel 1 (
    echo ==== F2 isolation: NOT ELEVATED %DATE% %TIME% ==== > "%LOG%"
    exit /b 1
)
echo ==== F2 isolation (clean boot) %DATE% %TIME% ==== > "%LOG%" 2>&1
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime" >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
echo ==== load image (no park) ==== >> "%LOG%" 2>&1
"%RR%" driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== GPU UUID probe: escape vector only, NVML + nvidia-smi, restore pair ==== >> "%LOG%" 2>&1
"%RR%" gpuuid --gpu-esc >> "%LOG%" 2>&1
echo gpuuid_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== nvdump ==== >> "%LOG%" 2>&1
"%RR%" nvdump >> "%LOG%" 2>&1
echo nvdump_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== stat ==== >> "%LOG%" 2>&1
"%RR%" stat >> "%LOG%" 2>&1
echo stat_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== disarm: remove the dxgkrnl hook before leaving ==== >> "%LOG%" 2>&1
"%RR%" disarm >> "%LOG%" 2>&1
echo disarm_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== nvidia-smi -q (after the probe restored the pair and the hook was removed) ==== >> "%LOG%" 2>&1
nvidia-smi -q >> "%LOG%" 2>&1
echo ==== status after ==== >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
echo f2_done >> "%LOG%" 2>&1
exit /b 0
