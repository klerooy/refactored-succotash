@echo off
rem _g57_auto.bat - one-shot ONLOGON runner for the G5/G6/G7 harness.
rem Registered by _register_g57_task.ps1, deletes its own task afterwards.
setlocal
cd /d "%~dp0"
rem Let the shell, storage services and the display driver come up.
for /L %%i in (1,1,20) do ping -n 2 127.0.0.1 >nul
echo ==== auto G5-G7 run %DATE% %TIME% ====
call _g57_test.bat > c17_new.txt 2>&1
echo test_exit=%errorlevel% >> c17_new.txt
RRSpoof.exe status >> c17_new.txt 2>&1
schtasks /delete /tn RRSpoofG57Test /f > auto_task_del.txt 2>&1
exit /b 0
