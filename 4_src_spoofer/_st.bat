@echo off
cd /d "%~dp0"
RRSpoof.exe hv --hv-status > _st.txt 2>&1
