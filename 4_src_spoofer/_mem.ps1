$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path $PSScriptRoot 'mem.txt'
$L = New-Object System.Collections.Generic.List[string]
function A([string]$s) { $L.Add($s); Write-Output $s }

$pats = @('2Q032LAA6ETT','707C18B1FEF525A5','XPG GAMMIX S70','58CE38CE00EE673C')
$targets = @()
foreach ($svc in @('StorSvc','smphost','Winmgmt')) {
    $s = Get-CimInstance Win32_Service -Filter ("Name='" + $svc + "'")
    if ($s) { A ('svc ' + $svc + ' state=' + $s.State + ' pid=' + $s.ProcessId); if ($s.ProcessId) { $targets += [int]$s.ProcessId } }
}
foreach ($p in (Get-Process WmiPrvSE)) { A ('proc WmiPrvSE pid=' + $p.Id); $targets += $p.Id }
$targets = $targets | Sort-Object -Unique
A ('targets: ' + ($targets -join ','))

$dll = Join-Path $env:SystemRoot 'System32\comsvcs.dll'
foreach ($pid_ in $targets) {
    $dmp = Join-Path $env:TEMP ('pd_' + $pid_ + '.dmp')
    Remove-Item $dmp -Force
    & rundll32.exe $dll, MiniDump $pid_ $dmp full
    Start-Sleep -Seconds 3
    if (-not (Test-Path $dmp)) { A ('  pid ' + $pid_ + ': dump failed'); continue }
    $len = (Get-Item $dmp).Length
    A ('  pid ' + $pid_ + ': dump ' + $len + ' bytes')
    $fs = [System.IO.File]::OpenRead($dmp)
    $buf = New-Object byte[] 4194304
    $carry = New-Object byte[] 0
    $found = @{}
    while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
        $chunk = New-Object byte[] ($carry.Length + $n)
        [Array]::Copy($carry, 0, $chunk, 0, $carry.Length)
        [Array]::Copy($buf, 0, $chunk, $carry.Length, $n)
        $s = [System.Text.Encoding]::ASCII.GetString($chunk)
        foreach ($p in $pats) { if ($s.Contains($p)) { $found[$p] = $true } }
        $u = [System.Text.Encoding]::Unicode.GetString($chunk)
        foreach ($p in $pats) { if ($u.Contains($p)) { $found[$p + ' (utf16)'] = $true } }
        $keep = [Math]::Min(64, $chunk.Length)
        $carry = New-Object byte[] $keep
        [Array]::Copy($chunk, $chunk.Length - $keep, $carry, 0, $keep)
    }
    $fs.Close()
    if ($found.Count -eq 0) { A ('    no pattern found') } else { foreach ($k in $found.Keys) { A ('    FOUND ' + $k) } }
    Remove-Item $dmp -Force
}

$L | Set-Content -Path $out -Encoding UTF8
