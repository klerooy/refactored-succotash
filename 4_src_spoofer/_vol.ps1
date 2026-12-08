$ErrorActionPreference = 'SilentlyContinue'
$exe = Join-Path $PSScriptRoot 'probe_vol2.exe'
$log = Join-Path $PSScriptRoot 'vol.txt'
Remove-Item $log -Force
foreach ($arg in @('\\.\C:', '\\.\D:', '\\.\PhysicalDrive0')) {
    Add-Content $log ('==== ' + $arg)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = $arg
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    $null = $p.Start()
    $done = $p.WaitForExit(8000)
    if ($done) {
        Add-Content $log ('exit=' + $p.ExitCode)
        Add-Content $log $p.StandardOutput.ReadToEnd()
        Add-Content $log $p.StandardError.ReadToEnd()
    } else {
        Add-Content $log 'HUNG (>8s) - killing'
        Add-Content $log $p.StandardOutput.ReadToEnd()
        $p.Kill()
    }
}
Get-Content $log
