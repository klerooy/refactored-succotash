# _register_g57_task.ps1 - register the one-shot G5-G7 harness at next logon,
# then restart the machine.  Run elevated (the caller does that through UAC).
$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $dir
$bat = Join-Path $dir '_g57_auto.bat'
$tr  = 'cmd.exe /c "' + $bat + '"'
schtasks /create /tn RRSpoofG57Test /tr $tr /sc onlogon /rl highest /f | Out-File -FilePath (Join-Path $dir 'auto_task_reg.txt') -Encoding ascii
if ($LASTEXITCODE -ne 0) {
    "register failed: $LASTEXITCODE" | Out-File -FilePath (Join-Path $dir 'auto_task_reg.txt') -Append -Encoding ascii
    exit 1
}
"registered" | Out-File -FilePath (Join-Path $dir 'auto_task_reg.txt') -Append -Encoding ascii
shutdown.exe /r /t 8 /c "RRSpoof G5-G7 test: rebooting to load the 14:13 build"
exit 0
