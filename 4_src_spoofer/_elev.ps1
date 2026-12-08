$ErrorActionPreference = 'Stop'
$dir = 'C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer'
$log = Join-Path $dir 'elev_launch.txt'
$bat = Join-Path $dir '_elev_target.bat'
try {
    $p = Start-Process -FilePath 'cmd.exe' `
        -ArgumentList '/c',"`"$bat`"" `
        -WorkingDirectory $dir -Verb RunAs -PassThru -Wait
    "exit=$($p.ExitCode)" | Out-File -FilePath $log -Encoding ascii
} catch {
    "ERR: $($_.Exception.Message)" | Out-File -FilePath $log -Encoding ascii
}
