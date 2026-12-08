$ErrorActionPreference = 'Stop'
$lines = Get-Content .\pdo_probe.txt
$bytes = New-Object System.Collections.Generic.List[byte]
foreach ($ln in $lines) {
    if ($ln -match '^\s*([0-9A-Fa-f]{4,8})\s+((?:[0-9A-Fa-f]{2}\s+)+)') {
        foreach ($b in ($matches[2].Trim() -split '\s+')) {
            [void]$bytes.Add([Convert]::ToByte($b, 16))
        }
    }
}
"blob=$($bytes.Count) byte(s)"
$buf = $bytes.ToArray()
function U32($off) { if ($off + 4 -le $buf.Length) { [BitConverter]::ToUInt32($buf, $off) } else { 0 } }
function U64($off) { if ($off + 8 -le $buf.Length) { [BitConverter]::ToUInt64($buf, $off) } else { 0 } }
function Hex($v) { '0x{0:x}' -f $v }
$g = 1024
if ((U32 $g) -ne 0x45544147) { "no GATE block at 1024: " + (Hex (U32 $g)); exit }
"pdo_count=$(U32 ($g+4)) gate_ok=$(U32 ($g+8)) gate_bad=$(U32 ($g+12)) hooks=$(U32 ($g+16)) gate_recs=$(U32 ($g+20)) armed=$(U32 ($g+24)) rules=$(U32 ($g+28))"
$off = $g + 32
for ($i = 0; $i -lt (U32 ($g+4)); $i++) {
    $dev = U64 $off; $drv = U64 ($off+8)
    "PDO[$i] dev=$(Hex $dev) drv=$(Hex $drv) vpb=$(U32 ($off+16)) dt=$(U32 ($off+20)) nlen=$(U32 ($off+24))"
    $off += 80
}
for ($i = 0; $i -lt (U32 ($g+20)); $i++) {
    $odev = U64 $off; $odrv = U64 ($off+8); $dev = U64 ($off+16); $ddrv = U64 ($off+24)
    $fobj = U64 ($off+32); $vpb = U32 ($off+40); $dt = U32 ($off+44); $flen = U32 ($off+48); $hit = U32 ($off+52)
    $nm = ''
    for ($k = 0; $k -lt 48; $k++) {
        $ch = [BitConverter]::ToUInt16($buf, $off + 56 + $k*2)
        if ($ch -eq 0) { break }
        $nm += [char]$ch
    }
    "GATE[$i] hit=$hit odev=$(Hex $odev) odrv=$(Hex $odrv) dev=$(Hex $dev) ddrv=$(Hex $ddrv) fobj=$(Hex $fobj) vpb=$vpb dt=$dt fname='$nm'"
    $off += 152
}
"";"---- hooks ----"
for ($i = 0; $i -lt (U32 ($g+16)); $i++) {
    $d = U64 $off; $nl = U32 ($off+8)
    $nm = ''
    for ($k = 0; $k -lt 24; $k++) {
        $ch = [BitConverter]::ToUInt16($buf, $off + 16 + $k*2)
        if ($ch -eq 0) { break }
        $nm += [char]$ch
    }
    "HOOK[$i] drv=$(Hex $d) nlen=$nl name='$nm'"
    $off += 64
}


