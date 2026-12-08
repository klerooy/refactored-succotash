@echo off
cd /d "%~dp0"
schtasks /Create /TN RRHelper /TR "C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer\_elev_run.bat" /SC ONCE /ST 00:00 /RL HIGHEST /F > helper.txt 2>&1
echo task_exit=%errorlevel% >> helper.txt
probe_vol3.exe \\.\C: \\.\PhysicalDrive1 \\.\PhysicalDrive0 > vol3.txt 2>&1
echo exit=%errorlevel% >> vol3.txt
