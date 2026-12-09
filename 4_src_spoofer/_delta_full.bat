@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set LOG=delta_full.txt
echo ==== DELTA full apply %DATE% %TIME% ==== > "%LOG%"
echo ==== status before ==== >> "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1
echo ==== restore --force ==== >> "%LOG%"
RRSpoof.exe restore --force >> "%LOG%" 2>&1
set RESTORE_EXIT=%errorlevel%
echo restore_exit=%RESTORE_EXIT% >> "%LOG%"
if not "%RESTORE_EXIT%"=="0" goto fail
echo ==== apply --new-id --no-park --verbose ==== >> "%LOG%"
RRSpoof.exe apply --new-id --no-park --verbose >> "%LOG%" 2>&1
set APPLY_EXIT=%errorlevel%
echo apply_exit=%APPLY_EXIT% >> "%LOG%"
if not "%APPLY_EXIT%"=="0" goto fail
echo ==== verify (volume/hostname pending expected) ==== >> "%LOG%"
RRSpoof.exe verify >> "%LOG%" 2>&1
echo verify_exit=%errorlevel% >> "%LOG%"
echo ==== preflight (reboot gate expected) ==== >> "%LOG%"
RRSpoof.exe preflight >> "%LOG%" 2>&1
echo preflight_exit=%errorlevel% >> "%LOG%"
echo ==== stat ==== >> "%LOG%"
RRSpoof.exe stat >> "%LOG%" 2>&1
echo ==== status after ==== >> "%LOG%"
RRSpoof.exe status >> "%LOG%" 2>&1
echo stage_full_done >> "%LOG%"
type "%LOG%"
echo ==== rebooting in 10 s ==== >> "%LOG%"
shutdown.exe /r /t 10
exit /b 0
:fail
echo STAGE FULL FAILED - no reboot >> "%LOG%"
type "%LOG%"
exit /b 3
