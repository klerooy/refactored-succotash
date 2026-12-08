@echo off
rem _hooktest.bat - exercise the disk IOCTL hook against volume-forwarded
rem queries while it is armed, without the pool sweep.
rem Run elevated.  Restores at the end so a surviving boot is clean.
setlocal
cd /d "%~dp0"
set "LOG=hooktest.txt"
set "RR=RRSpoof.exe"
set "FLAGS=--new-id --no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram --no-gpt --no-efi --no-boot --no-acpi --no-gpu-uuid"

echo ==== hook test %DATE% %TIME% ==== > %LOG%
echo ==== restore any prior state ==== >> %LOG%
"%RR%" restore --force --verbose >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
"%RR%" status >> %LOG% 2>&1

echo ==== arm disk hook only (no pool sweep) ==== >> %LOG%
"%RR%" apply %FLAGS% >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
"%RR%" stat >> %LOG% 2>&1

echo ==== diskcheck with the hook armed ==== >> %LOG%
"%RR%" diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%

echo ==== volume-forwarded queries (probe has a 20s kill guard) ==== >> %LOG%
powershell -NoProfile -Command "$p = Start-Process -FilePath 'probe_vol3.exe' -ArgumentList '\\.\C:','\\.\PhysicalDrive1','\\.\PhysicalDrive0' -RedirectStandardOutput 'probe_fix.txt' -RedirectStandardError 'probe_fix.err' -PassThru -NoNewWindow; if (-not $p.WaitForExit(20000)) { $p.Kill(); 'PROBE_KILLED_AFTER_20S' | Out-File -Append -Encoding ascii probe_fix.txt }" >> %LOG% 2>&1
type probe_fix.txt >> %LOG% 2>&1
if exist probe_fix.err type probe_fix.err >> %LOG% 2>&1

echo ==== diskcheck after the volume queries ==== >> %LOG%
"%RR%" diskcheck >> %LOG% 2>&1
echo check2_exit=%errorlevel% >> %LOG%
"%RR%" stat >> %LOG% 2>&1

echo ==== restore / disarm ==== >> %LOG%
"%RR%" restore --force --verbose >> %LOG% 2>&1
echo restore2_exit=%errorlevel% >> %LOG%
"%RR%" status >> %LOG% 2>&1
echo hooktest_done >> %LOG%
type %LOG%
