@echo off
cd /d "%~dp0"
RRSpoof.exe park > park_out.txt 2>&1
echo park_exit=%errorlevel% >> park_out.txt
RRSpoof.exe status >> park_out.txt 2>&1
exit /b 0
