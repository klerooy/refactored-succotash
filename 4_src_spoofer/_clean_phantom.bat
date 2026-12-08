@echo off
cd /d "%~dp0"
set LOG=clean_phantom.txt
echo ==== before ==== > %LOG%
reg query "HKLM\SYSTEM\CurrentControlSet\Enum\SCSI" >> %LOG% 2>&1
echo ==== delete non-present phantom ==== >> %LOG%
reg delete "HKLM\SYSTEM\CurrentControlSet\Enum\SCSI\Disk&Ven_&Prod_TOSHIBA-TR246" /f >> %LOG% 2>&1
echo delete_exit=%errorlevel% >> %LOG%
echo ==== after ==== >> %LOG%
reg query "HKLM\SYSTEM\CurrentControlSet\Enum\SCSI" >> %LOG% 2>&1
powershell -NoProfile -Command "Get-PnpDevice -Class DiskDrive -ErrorAction SilentlyContinue | Select-Object Status,Present,InstanceId | Format-Table -AutoSize | Out-String -Width 140" >> %LOG% 2>&1
echo clean_phantom_done >> %LOG%
