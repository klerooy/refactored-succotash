@echo off
cd /d "%~dp0"
echo ==== unarmed C: > ctrl_vol.txt
probe_vol2.exe \\.\C: >> ctrl_vol.txt 2>&1
echo exit=%errorlevel% >> ctrl_vol.txt
