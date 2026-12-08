@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Insiders\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /O2 _fwprobe.c /Fe:_fwprobe.exe
_fwprobe.exe
