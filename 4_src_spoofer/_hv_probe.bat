@echo off
setlocal
set "VSLANG=1033"
cd /d "%~dp0"

set "VS="
for %%P in (
    "C:\Program Files\Microsoft Visual Studio\18\Insiders"
    "C:\Program Files\Microsoft Visual Studio\18\Community"
    "C:\Program Files\Microsoft Visual Studio\18\Professional"
    "C:\Program Files\Microsoft Visual Studio\2022\Community"
    "C:\Program Files\Microsoft Visual Studio\2022\Professional"
    "C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
    "C:\Program Files\Microsoft Visual Studio\2022\BuildTools"
) do if not defined VS if exist "%%~P\VC\Auxiliary\Build\vcvars64.bat" set "VS=%%~P"
if not defined VS ( echo [ERROR] vcvars64.bat not found & exit /b 1 )
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 ( echo VCVARS_FAIL & exit /b 1 )

ml64 /nologo /c _hv_tf.asm
if errorlevel 1 ( echo ML_FAIL & exit /b 1 )

cl /nologo /O2 /W3 /Fe:_hv_probe.exe _hv_probe.c _hv_tf.obj
if errorlevel 1 ( echo CL_FAIL & exit /b 1 )

del /q _hv_tf.obj >nul 2>nul
echo built _hv_probe.exe
