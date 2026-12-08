@echo off
cd /d "%~dp0"
set LOG=run2.txt
echo ==== diskprobe > %LOG% 2>&1
RRSpoof.exe diskprobe >> %LOG% 2>&1
echo ==== cycle >> %LOG% 2>&1
RRSpoof.exe cycle --no-park >> %LOG% 2>&1
echo cycle_exit=%errorlevel% >> %LOG% 2>&1
echo ==== stat >> %LOG% 2>&1
RRSpoof.exe stat >> %LOG% 2>&1
echo ==== diskcheck >> %LOG% 2>&1
RRSpoof.exe diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG% 2>&1
