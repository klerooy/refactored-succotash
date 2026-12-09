$ErrorActionPreference = 'Stop'
$dir = 'C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer'
$bat = Join-Path $dir '_postboot2.bat'
$user = "$env:USERDOMAIN\$env:USERNAME"
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + $bat + '"')
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName 'RRSpoofPostBoot' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
$t = Get-ScheduledTask -TaskName 'RRSpoofPostBoot'
"registered: $($t.TaskName) state=$($t.State) user=$($t.Principal.UserId) runlevel=$($t.Principal.RunLevel)"
