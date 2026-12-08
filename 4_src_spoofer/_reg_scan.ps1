$ErrorActionPreference = 'SilentlyContinue'
$needles = @('58CE38CE00EE673C', '98TB7533K4FP', '707C18B1FEF525A5', 'TOSHIBA-TR200')
$roots = @(
  'HKLM:\SYSTEM\CurrentControlSet\Enum\SCSI',
  'HKLM:\SYSTEM\CurrentControlSet\Enum\STORAGE',
  'HKLM:\SYSTEM\CurrentControlSet\Enum\ROOT',
  'HKLM:\SYSTEM\CurrentControlSet\Services\partmgr',
  'HKLM:\SYSTEM\CurrentControlSet\Services\disk',
  'HKLM:\SYSTEM\CurrentControlSet\Services\storport',
  'HKLM:\SYSTEM\CurrentControlSet\Control\Storage',
  'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceClasses'
)
function Check-Data($where, $data) {
    if ($data -is [byte[]]) {
        $ascii = [Text.Encoding]::ASCII.GetString($data)
        $uni   = [Text.Encoding]::Unicode.GetString($data)
        foreach ($n in $needles) {
            if ($ascii.Contains($n)) { "HIT ascii $n at $where" }
            if ($uni.Contains($n))   { "HIT wide  $n at $where" }
        }
    } elseif ($data -is [string]) {
        foreach ($n in $needles) { if ($data.Contains($n)) { "HIT str   $n at $where" } }
    } elseif ($data -is [string[]]) {
        foreach ($s in $data) { foreach ($n in $needles) { if ($s.Contains($n)) { "HIT multi $n at $where" } } }
    }
}
$keys = 0
foreach ($r in $roots) {
    Get-ChildItem $r -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        $keys++
        $k = $_
        foreach ($v in $k.GetValueNames()) {
            Check-Data ($k.Name + ' :: ' + $v) $k.GetValue($v)
        }
    }
}
"scanned $keys keys"
