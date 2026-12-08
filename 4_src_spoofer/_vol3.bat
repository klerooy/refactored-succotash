@echo off
cd /d "%~dp0"
probe_vol3.exe \\.\C: \\.\PhysicalDrive1 \\.\PhysicalDrive0 > vol3.txt 2>&1
echo exit=%errorlevel% >> vol3.txt
