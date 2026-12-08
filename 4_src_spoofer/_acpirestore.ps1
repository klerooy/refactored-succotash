$ErrorActionPreference = 'Stop'
$sig = 'DSDT'
$origBytes = [System.IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'dsdt_orig.bin'))
$base = "HKLM:\HARDWARE\ACPI\$sig"
$found = $null
Get-ChildItem $base -Recurse | ForEach-Object {
    $k = $_
    foreach ($n in $k.GetValueNames()) {
        $v = $k.GetValue($n)
        if ($v -is [byte[]] -and $v.Length -eq $origBytes.Length) {
            $script:found = [pscustomobject]@{ Path = $k.PSPath; Name = $n }
        }
    }
}
if (-not $found) { 'NO_TABLE'; exit 1 }
Set-ItemProperty -Path $found.Path -Name $found.Name -Value $origBytes -Type Binary
$read = (Get-Item $found.Path).GetValue($found.Name)
"restored oem='" + [System.Text.Encoding]::ASCII.GetString($read,0x0A,6) + "' tid='" + [System.Text.Encoding]::ASCII.GetString($read,0x10,8) + "' len=" + $read.Length
