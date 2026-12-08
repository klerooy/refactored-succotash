$ErrorActionPreference = 'Stop'
$sig = 'DSDT'
$base = "HKLM:\HARDWARE\ACPI\$sig"
$found = $null
Get-ChildItem $base -Recurse | ForEach-Object {
    $k = $_
    foreach ($n in $k.GetValueNames()) {
        $v = $k.GetValue($n)
        if ($v -is [byte[]] -and $v.Length -ge 36 -and
            [System.Text.Encoding]::ASCII.GetString($v,0,4) -eq $sig) {
            $script:found = [pscustomobject]@{ Path = $k.PSPath; Name = $n; Data = $v }
        }
    }
}
if (-not $found) { 'NO_TABLE'; exit 1 }
"found = $($found.Path)  value=$($found.Name)  len=$($found.Data.Length)"
$orig = [byte[]]$found.Data.Clone()
[System.IO.File]::WriteAllBytes((Join-Path $PSScriptRoot 'dsdt_orig.bin'), $orig)
"orig oem='" + [System.Text.Encoding]::ASCII.GetString($orig,0x0A,6) + "' tid='" + [System.Text.Encoding]::ASCII.GetString($orig,0x10,8) + "'"
$new = [byte[]]$orig.Clone()
$oem = [System.Text.Encoding]::ASCII.GetBytes('MSI_NB')
[Array]::Copy($oem, 0, $new, 0x0A, 6)
$tid = [System.Text.Encoding]::ASCII.GetBytes('MS-7TEST')
[Array]::Copy($tid, 0, $new, 0x10, 8)
$new[9] = 0
$sum = 0
for ($i = 0; $i -lt $new.Length; $i++) { $sum = ($sum + $new[$i]) -band 0xFF }
$new[9] = [byte]((0 - $sum) -band 0xFF)
Set-ItemProperty -Path $found.Path -Name $found.Name -Value $new -Type Binary
$read = (Get-Item $found.Path).GetValue($found.Name)
"after write: oem='" + [System.Text.Encoding]::ASCII.GetString($read,0x0A,6) + "' tid='" + [System.Text.Encoding]::ASCII.GetString($read,0x10,8) + "'"
$sum2 = 0
for ($i = 0; $i -lt $read.Length; $i++) { $sum2 = ($sum2 + $read[$i]) -band 0xFF }
"checksum byte=" + $read[9] + " sum=" + $sum2
