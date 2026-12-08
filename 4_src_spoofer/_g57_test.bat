@echo off
rem _g57_test.bat - C17-C24 checks for the G5/G6/G7 additions.
rem
rem Boot0000 (G5), ACPI OEM ids (G7) and the NVIDIA 16-byte UUID (G6) are all
rem volatile: they live in kernel memory and go back to the firmware value at
rem the next boot.  The test therefore reads, applies only those three vectors,
rem verifies, then restores.  Run _play.bat afterwards for the production
rem session and the C10 in-game check.
setlocal enabledelayedexpansion
cd /d "%~dp0"
set "RR=RRSpoof.exe"
if not exist "%RR%" ( echo [ERROR] %RR% not found & exit /b 1 )
net session >nul 2>&1 || ( echo [ERROR] run this elevated & exit /b 1 )

echo.
echo ==== C17: read-only scan of the new surfaces ====
"%RR%" scan 2>&1 | findstr /i /c:"boot:" /c:"acpi:" /c:"gpu-uuid:"
echo.

echo ==== C18: Boot0000 GUID before apply ====
"%RR%" scan 2>&1 | findstr /i /c:"boot: Boot0000"
echo.

echo ==== C19: targeted apply - boot + acpi + gpu-uuid only ====
"%RR%" restore --force
"%RR%" apply --no-disk --no-firmware --no-bios-registry --no-nic --no-monitor ^
  --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids ^
  --no-hostname --no-gpt --no-pnp --no-efi
echo.
echo C19: expect a "boot:" line with the detour armed, an "acpi:" line with
echo      table headers rewritten plus "API detour verified in-kernel", and a
echo      "gpu-uuid:" line with old -^> new.
echo      A "not installed"/"skipped" line is a FAIL for that vector
echo      (0xA4 no export/signature, 0xA5 prologue, 0xA6 pool, 0xA7 rel32,
echo      0xA8 the jump did not stick; ACPI: 0xB3 no hook, 0xB4 write failed).
echo.

echo ==== C20: verify the three vectors ====
"%RR%" verify
echo.
echo C20: expect "boot: SPOOFED", "acpi: SPOOFED=n ORIGINAL/CHANGED=0",
echo      "gpu-uuid: SPOOFED".
echo.

echo ==== C21: Boot0000 GUID after apply (detour view) ====
"%RR%" scan 2>&1 | findstr /i /c:"boot: Boot0000"
echo.
echo C21: must differ from the C18 value and stay 16 hex digits + "...".
echo.

echo ==== C22: ACPI OEM ids after apply ====
"%RR%" scan 2>&1 | findstr /i /c:"acpi:"
echo.
echo C22: every present table must show MSI_NB and an MS-7 table id, with no
echo      "bad checksum".
echo.

echo ==== C23: restore the three volatile patches ====
"%RR%" restore --force
echo.
echo C23: expect "boot: detour removed", "acpi: ... restored" (or
echo      "journal dropped" when no image was loaded) and no error line.
echo.

echo ==== C24: journals cleared ====
"%RR%" status 2>&1 | findstr /i /c:"journals:"
echo.
echo C24: boot=0 acpi=0 gpu-uuid=0.  Any 1 means restore failed; do not run
echo      _play.bat until it is 0 (apply refuses a vector with a live journal).
echo.
echo Next: _play.bat, then the C10 session on a fresh Steam account.
exit /b 0
