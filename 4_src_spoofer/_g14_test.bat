@echo off
rem _g14_test.bat - C11-C16 checks for the G1/G2/G3/G4 additions.
rem
rem Read-only for the hardware vectors: the only apply is the targeted
rem traces+tpm+efi pass, and it runs after a forced restore so no other
rem journal is active.  Run _play.bat afterwards for the production session.
setlocal
cd /d "%~dp0"
set "RR=RRSpoof.exe"
if not exist "%RR%" ( echo [ERROR] %RR% not found & exit /b 1 )
net session >nul 2>&1 || ( echo [ERROR] run this elevated & exit /b 1 )

echo.
echo ==== C11: EFI seed presence (read-only scan) ====
"%RR%" scan 2>&1 | findstr /i "efi:"
echo.

echo ==== C12: EAC install state (must be absent after apply) ====
set "C12=0"
reg query "HKLM\SOFTWARE\EasyAntiCheat_EOS" >nul 2>&1
if not errorlevel 1 ( echo C12 FAIL 64-bit key present & set "C12=1" ) else ( echo C12 OK 64-bit key absent )
reg query "HKLM\SOFTWARE\Wow6432Node\EasyAntiCheat_EOS" >nul 2>&1
if not errorlevel 1 ( echo C12 FAIL WOW64 key present & set "C12=1" ) else ( echo C12 OK WOW64 key absent )
reg query "HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS" >nul 2>&1
if not errorlevel 1 ( echo C12 FAIL service key present & set "C12=1" ) else ( echo C12 OK service key absent )
if exist "%ProgramFiles(x86)%\EasyAntiCheat_EOS" ( echo C12 FAIL install dir present & set "C12=1" ) else ( echo C12 OK install dir absent )
if "%C12%"=="1" ( echo C12 RESULT: residual EAC state - rerun apply after closing the game ) else ( echo C12 RESULT: PASS )
echo.

echo ==== C13: TPM quote/attestation cache (no live TPM) ====
"%RR%" scan 2>&1 | findstr /i "tpm:"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\TPM\PlatformQuoteKeys" /v EacQuoteKey >nul 2>&1
if not errorlevel 1 ( echo C13 FAIL EacQuoteKey present ) else ( echo C13 OK EacQuoteKey absent )
reg query "HKLM\SYSTEM\CurrentControlSet\Services\TPM\PlatformQuoteKeys" >nul 2>&1
if not errorlevel 1 ( echo C13 INFO PlatformQuoteKeys key still present - check for non-EAC values ) else ( echo C13 OK PlatformQuoteKeys pruned )
echo.

echo ==== C14: --tpm-clear path (dry run; no TPM here) ====
"%RR%" apply --tpm-clear --dry-run 2>&1 | findstr /i "tpm-clear"
echo.

echo ==== C15: targeted apply - traces + tpm + efi only ====
"%RR%" restore --force
"%RR%" apply --no-disk --no-firmware --no-bios-registry --no-nic --no-monitor ^
  --no-winid --no-volume --no-extra --no-gameids --no-hostname --no-gpt --no-pnp ^
  --no-boot --no-acpi --no-gpu-uuid
echo.

echo ==== C16: verify the applied state ====
"%RR%" verify
echo.
echo C16: expect traces RESIDUAL=0, efi SPOOFED=1 (or skipped when the seed
echo      is absent) and no "not applied" line for traces/efi.
echo.
echo Next: run _play.bat for the full production apply, then the C10 session.
exit /b 0
