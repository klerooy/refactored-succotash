@echo off
setlocal
set "VSLANG=1033"
cd /d "%~dp0"
set "VS="
for %%P in (
    "C:\Program Files\Microsoft Visual Studio\18\Insiders"
    "C:\Program Files\Microsoft Visual Studio\2022\Community"
) do if not defined VS if exist "%%~P\VC\Auxiliary\Build\vcvars64.bat" set "VS=%%~P"
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
dumpbin /nologo /disasm:nobytes driver\spoof_drv.sys > _drv_disasm.txt
