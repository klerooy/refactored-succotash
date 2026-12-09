@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set LOG=stage2_now.txt
echo ==== stage 2 now %DATE% %TIME% ==== > "%LOG%"
echo ==== status before ==== >> "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1
echo ==== cycle --no-park --allow-resident --verbose ==== >> "%LOG%"
RRSpoof.exe cycle --no-park --allow-resident --verbose >> "%LOG%" 2>&1
set CYCLE_EXIT=%errorlevel%
echo cycle_exit=%CYCLE_EXIT% >> "%LOG%"
echo ==== preflight --allow-resident ==== >> "%LOG%"
RRSpoof.exe preflight --allow-resident >> "%LOG%" 2>&1
echo preflight_exit=%errorlevel% >> "%LOG%"
echo ==== diskcheck ==== >> "%LOG%"
RRSpoof.exe diskcheck >> "%LOG%" 2>&1
echo diskcheck_exit=%errorlevel% >> "%LOG%"
echo ==== nvidia-smi UUID ==== >> "%LOG%"
nvidia-smi -q 2>&1 | findstr /C:"GPU UUID" >> "%LOG%"
echo ==== status after ==== >> "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1
echo stage2_now_done >> "%LOG%"
type "%LOG%"
exit /b %CYCLE_EXIT%
