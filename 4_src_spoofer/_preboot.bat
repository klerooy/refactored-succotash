@echo off
cd /d "%~dp0"
RRSpoof.exe restore --force > preboot_restore.txt 2>&1
echo restore_exit=%errorlevel% >> preboot_restore.txt
RRSpoof.exe status >> preboot_restore.txt 2>&1
