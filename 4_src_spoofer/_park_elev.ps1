$ErrorActionPreference = 'Stop'
$dir = 'C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer'
$bat = Join-Path $dir '_park_test.bat'
$p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c',"`"$bat`"" -WorkingDirectory $dir -Verb RunAs -PassThru -Wait
"exit=$($p.ExitCode)"
