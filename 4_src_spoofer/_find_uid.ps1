$ErrorActionPreference = 'SilentlyContinue'
$needle = '58CE38CE00EE673C'
$ascii  = [Text.Encoding]::ASCII.GetBytes($needle)
$utf16  = [Text.Encoding]::Unicode.GetBytes($needle)

function Scan-Bytes([byte[]]$hay, [byte[]]$pat) {
    $lim = $hay.Length - $pat.Length
    for ($i = 0; $i -le $lim; $i++) {
        if ($hay[$i] -ne $pat[0]) { continue }
        $ok = $true
        for ($k = 1; $k -lt $pat.Length; $k++) {
            if ($hay[$i+$k] -ne $pat[$k]) { $ok = $false; break }
        }
        if ($ok) { return $i }
    }
    return -1
}

$roots = @(
    "$env:ProgramData\Microsoft\Windows",
    "$env:ProgramData\Microsoft\Storage",
    "$env:windir\System32\LogFiles",
    "$env:windir\System32\config\systemprofile\AppData\Local",
    "$env:windir\ServiceProfiles\LocalService\AppData\Local",
    "$env:windir\ServiceProfiles\NetworkService\AppData\Local",
    "$env:windir\System32\DriverStore\FileRepository"
)
foreach ($r in $roots) {
    if (-not (Test-Path $r)) { "MISS $r"; continue }
    "SCAN $r"
    Get-ChildItem -LiteralPath $r -Recurse -File -Force |
        Where-Object { $_.Length -gt 0 -and $_.Length -lt 40MB } |
        ForEach-Object {
            $f = $_
            try { $b = [IO.File]::ReadAllBytes($f.FullName) } catch { return }
            $a = Scan-Bytes $b $ascii
            $u = Scan-Bytes $b $utf16
            if ($a -ge 0 -or $u -ge 0) {
                "HIT {0} ascii={1} utf16={2} size={3}" -f $f.FullName, $a, $u, $f.Length
            }
        }
}

"REG"
$keys = @(
    'HKLM\SYSTEM\CurrentControlSet\Services\StorSvc',
    'HKLM\SYSTEM\CurrentControlSet\Control\Storage',
    'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Storage',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Storage'
)
$i = 0
foreach ($k in $keys) {
    $out = Join-Path $env:TEMP ("regscan{0}.reg" -f $i)
    ++$i
    $r = reg export $k $out /y 2>&1
    if (Test-Path $out) {
        $t = Get-Content $out -Raw
        $hit = $t.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase)
        "$k -> " + $(if ($hit -ge 0) { "HIT at $hit" } else { "no ($($t.Length) chars)" })
        Remove-Item $out -Force
    } else {
        "$k -> export failed: $r"
    }
}
"find_uid_done"
