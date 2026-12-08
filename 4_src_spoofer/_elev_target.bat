@echo off
cd /d "%~dp0"
call _g57_test.bat > c17.txt 2>&1
echo test_exit=%errorlevel% >> c17.txt
exit /b 0
