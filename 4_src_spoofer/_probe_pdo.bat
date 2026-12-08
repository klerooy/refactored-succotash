@echo off
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0_probe_pdo.ps1" > pdo_probe.txt 2>&1
RRSpoof.exe stat >> pdo_probe.txt 2>&1
RRSpoof.exe dump >> pdo_probe.txt 2>&1
