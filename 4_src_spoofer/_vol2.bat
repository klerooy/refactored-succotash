@echo off
cd /d "%~dp0"
echo ==== armed C: > vol2.txt
probe_vol2.exe \\.\C: >> vol2.txt 2>&1
echo exit=%errorlevel% >> vol2.txt
echo ==== armed PD0 >> vol2.txt
probe_vol2.exe \\.\PhysicalDrive0 >> vol2.txt 2>&1
echo exit=%errorlevel% >> vol2.txt
