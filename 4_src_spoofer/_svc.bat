@echo off
sc stop StorSvc >nul 2>&1
timeout /t 3 /nobreak >nul
sc start StorSvc >> C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer\_svc.txt 2>&1

