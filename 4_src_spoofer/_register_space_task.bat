@echo off
cd /d "%~dp0"
schtasks /create /tn RRSpoofSpaceTest /tr "cmd.exe /c C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer\_space_test.bat" /sc onlogon /rl highest /f
echo create_exit=%errorlevel%
schtasks /query /tn RRSpoofSpaceTest /v /fo list | findstr /i "TaskName Status Run As Logon"
