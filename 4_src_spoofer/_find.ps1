$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path $PSScriptRoot 'find.txt'
$roots = @(
 'HKLM\SYSTEM\CurrentControlSet\Services\StorSvc',
 'HKLM\SYSTEM\CurrentControlSet\Services\stornvme',
 'HKLM\SYSTEM\CurrentControlSet\Services\storport',
 'HKLM\SYSTEM\CurrentControlSet\Services\disk',
 'HKLM\SYSTEM\CurrentControlSet\Services\partmgr',
 'HKLM\SYSTEM\CurrentControlSet\Control\Storage',
 'HKLM\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies',
 'HKLM\SYSTEM\CurrentControlSet\Control\Class',
 'HKLM\SYSTEM\CurrentControlSet\Enum\SCSI',
 'HKLM\SYSTEM\CurrentControlSet\Enum\NVMe',
 'HKLM\SYSTEM\CurrentControlSet\Enum\SWD',
 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion',
 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WMI',
 'HKLM\SYSTEM\CurrentControlSet\Control\WMI'
)
$pats = @('2Q032LAA6ETT','707C18B1FEF525A5','XPG GAMMIX S70','58CE38CE00EE673C')
$lines = New-Object System.Collections.Generic.List[string]
foreach ($pat in $pats) {
    $lines.Add('### ' + $pat)
    foreach ($r in $roots) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $res = & reg.exe query $r /f $pat /s /d 2>$null
        if ($LASTEXITCODE -eq 0 -and $res) {
            $lines.Add('  [' + $r + ']  (' + $sw.Elapsed.TotalSeconds.ToString('0.0') + 's)')
            foreach ($l in $res) { $lines.Add('    ' + $l) }
        }
    }
}
$lines | Set-Content -Path $out -Encoding UTF8
Write-Output ('lines=' + $lines.Count)
