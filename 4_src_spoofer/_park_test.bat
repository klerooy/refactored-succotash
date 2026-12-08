@echo off
cd /d "C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer"
(
echo ---- status ----
RRSpoof.exe status
echo ---- park ----
RRSpoof.exe park
echo park_exit=%errorlevel%
echo ---- status after ----
RRSpoof.exe status
) > park_out.txt 2>&1
exit /b 0
