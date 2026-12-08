$ErrorActionPreference = 'Stop'
$dir = 'C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer'
$bat = Join-Path $dir '_park.bat'
try {
    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c',"`"$bat`"" `
        -WorkingDirectory $dir -Verb RunAs -PassThru -Wait
    "exit=$($p.ExitCode)" | Out-File -FilePath (Join-Path $dir 'park_launch.txt') -Encoding ascii
} catch {
    "ERR: $($_.Exception.Message)" | Out-File -FilePath (Join-Path $dir 'park_launch.txt') -Encoding ascii
}
