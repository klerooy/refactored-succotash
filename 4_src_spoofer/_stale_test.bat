@echo off
cd /d "C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer"
(
echo ---- loading driver for stale cleanup ----
RRSpoof.exe restore --force
echo ---- direct NtQuerySystemInformation 0x4C probe ----
"C:\Users\adm\AppData\Local\Temp\opencode\fwtest3.exe"
echo ---- gft probe ----
"C:\Users\adm\AppData\Local\Temp\opencode\fwtest.exe"
) > stale_run.txt 2>&1
exit /b 0
