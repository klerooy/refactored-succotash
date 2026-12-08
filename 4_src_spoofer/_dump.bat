@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Insiders\VC\Auxiliary\Build\vcvars64.bat" >nul
dumpbin /nologo /imports RRSpoof.exe > _imports_rr.txt
dumpbin /nologo /imports _fwprobe.exe > _imports_fw.txt
