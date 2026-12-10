@echo off
setlocal
set "VSLANG=1033"
cd /d "%~dp0"
set "VS="
for %%P in (
    "C:\Program Files\Microsoft Visual Studio\18\Insiders"
    "C:\Program Files\Microsoft Visual Studio\2022\Community"
    "C:\Program Files\Microsoft Visual Studio\2022\Professional"
    "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community"
) do if not defined VS if exist "%%~P\VC\Auxiliary\Build\vcvars64.bat" set "VS=%%~P"
if not defined VS ( echo no vcvars & exit /b 1 )
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /O2 /MT /W3 /D_WIN32_WINNT=0x0A00 _cptest.c /Fe:_cptest.exe /link /SUBSYSTEM:CONSOLE || exit /b 1
echo built
