@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set LOG=delta_stage2.txt
echo ==== DELTA stage 2 cycle %DATE% %TIME% ==== > "%LOG%"
echo ==== status before ==== >> "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1
echo ==== cycle --no-park --allow-resident --verbose ==== >> "%LOG%"
RRSpoof.exe cycle --no-park --allow-resident --verbose >> "%LOG%" 2>&1
set CYCLE_EXIT=%errorlevel%
echo cycle_exit=%CYCLE_EXIT% >> "%LOG%"
echo ==== preflight --allow-resident ==== >> "%LOG%"
RRSpoof.exe preflight --allow-resident >> "%LOG%" 2>&1
echo preflight_exit=%errorlevel% >> "%LOG%"
echo ==== stat ==== >> "%LOG%"
RRSpoof.exe stat >> "%LOG%" 2>&1
echo ==== diskcheck ==== >> "%LOG%"
RRSpoof.exe diskcheck >> "%LOG%" 2>&1
echo diskcheck_exit=%errorlevel% >> "%LOG%"
echo ==== consistency ==== >> "%LOG%"
RRSpoof.exe consistency >> "%LOG%" 2>&1
echo ==== nvidia-smi UUID ==== >> "%LOG%"
nvidia-smi -q 2>&1 | findstr /C:"GPU UUID" >> "%LOG%"
echo ==== status after ==== >> "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1
echo stage2_done >> "%LOG%"
type "%LOG%"
exit /b %CYCLE_EXIT%
