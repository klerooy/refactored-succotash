@echo off
rem _hv_live.bat - B2 live per-CPU virtualization test (probe, sandbox, start,
rem status, stop). Run elevated after a fresh boot.
setlocal EnableExtensions
cd /d "%~dp0"
set "RR=RRSpoof.exe"
set "LOG=hv_live.txt"
net session >nul 2>&1
if errorlevel 1 (
    echo ==== HV live: NOT ELEVATED %DATE% %TIME% ==== > "%LOG%" 2>&1
    type "%LOG%"
    exit /b 1
)
echo ==== HV B2 live test %DATE% %TIME% ==== > "%LOG%" 2>&1
powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; (Get-CimInstance Win32_Processor | Select-Object -First 1).Name; (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors" >> "%LOG%" 2>&1
echo ==== status before ==== >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
echo ==== revert active journals ==== >> "%LOG%" 2>&1
"%RR%" restore --force >> "%LOG%" 2>&1
echo restore_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== load image (no park, keep resident) ==== >> "%LOG%" 2>&1
"%RR%" driver --no-park >> "%LOG%" 2>&1
echo driver_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== hv probe ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-probe >> "%LOG%" 2>&1
echo probe_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== hv sandbox selftest ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-test >> "%LOG%" 2>&1
echo test_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== live start (all processors) ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-start >> "%LOG%" 2>&1
echo start_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== live status 1 ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status1_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== workload: 4s of parallel CPU churn + more status ==== >> "%LOG%" 2>&1
start "" /b cmd /c "for /l %%i in (1,1,3) do @powershell -NoProfile -Command \"1..400000 | ForEach-Object { [math]::Sqrt($_) } | Out-Null\"" >> "%LOG%" 2>&1
ping -n 5 127.0.0.1 >nul
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status2_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== live stop (all processors) ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-stop >> "%LOG%" 2>&1
echo stop_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== live status after stop ==== >> "%LOG%" 2>&1
"%RR%" hv --hv-status >> "%LOG%" 2>&1
echo status3_exit=%errorlevel% >> "%LOG%" 2>&1
echo ==== status after ==== >> "%LOG%" 2>&1
"%RR%" status >> "%LOG%" 2>&1
echo hv_live_done >> "%LOG%" 2>&1
type "%LOG%"
exit /b 0
