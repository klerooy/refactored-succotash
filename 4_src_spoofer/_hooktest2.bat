@echo off
rem _hooktest2.bat - re-arm the disk hook without the pool sweep and issue the
rem exact volume-forwarded property set that used to hang (prop 20).
setlocal
cd /d "%~dp0"
set "LOG=hooktest2.txt"
set "RR=RRSpoof.exe"
set "FLAGS=--no-park --verbose --no-firmware --no-bios-registry --no-nic --no-monitor --no-winid --no-volume --no-tpm --no-extra --no-traces --no-gameids --no-hostname --no-pnp --no-ram --no-gpt --no-efi --no-boot --no-acpi --no-gpu-uuid"

echo ==== hook test 2 %DATE% %TIME% ==== > %LOG%
echo ==== restore prior state ==== >> %LOG%
"%RR%" restore --force --verbose >> %LOG% 2>&1
echo restore_exit=%errorlevel% >> %LOG%
"%RR%" status >> %LOG% 2>&1

echo ==== arm disk hook (no pool sweep) ==== >> %LOG%
"%RR%" apply %FLAGS% >> %LOG% 2>&1
echo apply_exit=%errorlevel% >> %LOG%
"%RR%" stat >> %LOG% 2>&1

echo ==== volume-forwarded properties 0,2,3,20,27,28 ==== >> %LOG%
probe_vol3.exe \\.\C: 0,2,3,20,27,28 > probe2.txt 2>&1
echo probe_exit=%errorlevel% >> %LOG%
type probe2.txt >> %LOG%

echo ==== hold 30s to expose any late double-free (07.12 took ~23s) ==== >> %LOG%
ping -n 31 127.0.0.1 >nul

"%RR%" stat >> %LOG% 2>&1
"%RR%" diskcheck >> %LOG% 2>&1
echo check_exit=%errorlevel% >> %LOG%

echo ==== raw NVMe disk properties ==== >> %LOG%
probe_vol3.exe \\.\PhysicalDrive1 0,2,3,20 > probe2b.txt 2>&1
echo probe2_exit=%errorlevel% >> %LOG%
type probe2b.txt >> %LOG%
"%RR%" stat >> %LOG% 2>&1

echo ==== restore / disarm ==== >> %LOG%
"%RR%" restore --force --verbose >> %LOG% 2>&1
echo restore2_exit=%errorlevel% >> %LOG%
"%RR%" status >> %LOG% 2>&1
echo hooktest2_done >> %LOG%
