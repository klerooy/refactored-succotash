# _postboot.ps1 - run once after a full Restart.
#
# It first proves the running kernel is newer than driver\spoof_drv.sys (the
# stale ~870efe29.sys image from the 11:22 load cannot be unloaded, so only a
# real restart replaces it), then runs the C17-C24 harness elevated and prints
# the lines that decide G5/G6/G7.
$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $dir

$sys   = Join-Path $dir 'driver\spoof_drv.sys'
$built = (Get-Item $sys).LastWriteTime
$boot  = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
"image built : $built"
"last boot   : $boot"
if ($boot -lt $built) {
    Write-Host ""
    Write-Host ("NOT REBOOTED: the kernel predates the {0} image. Do a full " +
                "Restart (Start > Power > Restart), not Shutdown, then run " +
                "this script again.") -f $built.ToString('HH:mm') `
                -ForegroundColor Red
    exit 2
}
"reboot confirms a kernel newer than the image is live"
""

$bat = Join-Path $dir '_g57_test.bat'
$p = Start-Process -FilePath 'cmd.exe' `
    -ArgumentList '/c', "`"$bat`"" `
    -WorkingDirectory $dir -Verb RunAs -PassThru -Wait
"harness exit=$($p.ExitCode)"
""

$log = Join-Path $dir 'c17.txt'
if (-not (Test-Path $log)) {
    Write-Host "no c17.txt was produced" -ForegroundColor Red
    exit 3
}
"==== decisive lines ===="
Get-Content $log | Where-Object {
    $_ -match '^==== C\d+' -or
    $_ -match '^\s*(boot|acpi|gpu-uuid|journals):' -or
    $_ -match 'test_exit='
} | ForEach-Object { $_ }
