$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path $PSScriptRoot 'dev.txt'
$L = New-Object System.Collections.Generic.List[string]
function A([string]$s) { $L.Add($s) }

foreach ($d in (Get-PnpDevice -Class Disk)) {
    A ('==== ' + $d.InstanceId)
    A ('  FriendlyName=' + $d.FriendlyName)
    $props = Get-PnpDeviceProperty -InstanceId $d.InstanceId
    foreach ($p in $props) {
        if ($p.Data -is [byte[]]) { $v = 'bytes[' + $p.Data.Length + ']' } else { $v = ($p.Data -join '|') }
        A ('  PROP ' + $p.KeyName + ' = ' + $v)
    }
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Enum\' + $d.InstanceId
    A ('  ---- reg values ' + $k)
    $ip = Get-ItemProperty -Path $k
    if ($ip) { foreach ($n in $ip.PSObject.Properties) { if ($n.Name -notlike 'PS*') { A ('    ' + $n.Name + ' = ' + $n.Value) } } }
    foreach ($sub in (Get-ChildItem -Path $k)) {
        A ('  ---- reg subkey ' + $sub.PSChildName)
        $sp = Get-ItemProperty -Path $sub.PSPath
        if ($sp) { foreach ($n in $sp.PSObject.Properties) { if ($n.Name -notlike 'PS*') { A ('    ' + $n.Name + ' = ' + $n.Value) } } }
        foreach ($sub2 in (Get-ChildItem -Path $sub.PSPath)) {
            A ('  ---- reg subkey ' + $sub.PSChildName + '\' + $sub2.PSChildName)
            $sp2 = Get-ItemProperty -Path $sub2.PSPath
            if ($sp2) { foreach ($n in $sp2.PSObject.Properties) { if ($n.Name -notlike 'PS*') { A ('    ' + $n.Name + ' = ' + $n.Value) } } }
        }
    }
}

A ''
A '==== DEVICEMAP'
$dm = 'HKLM:\HARDWARE\DEVICEMAP\Scsi'
if (Test-Path $dm) {
    Get-ChildItem -Path $dm -Recurse | ForEach-Object {
        $vals = Get-ItemProperty -Path $_.PSPath
        if ($vals) {
            foreach ($n in $vals.PSObject.Properties) {
                if ($n.Name -notlike 'PS*') { A ('  ' + $_.PSPath.Replace('Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\', 'HKLM\') + ' :: ' + $n.Name + ' = ' + $n.Value) }
            }
        }
    }
}

A ''
A '==== WMI'
Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | ForEach-Object { A ('  Phys ' + $_.DeviceId + ' SN=' + $_.SerialNumber + ' UID=' + $_.UniqueId + ' FN=' + $_.FriendlyName + ' ASN=' + $_.AdapterSerialNumber) }
Get-Disk | ForEach-Object { A ('  Disk ' + $_.Number + ' SN=' + $_.SerialNumber + ' UID=' + $_.UniqueId + ' Model=' + $_.Model + ' Bus=' + $_.BusType) }

$L | Set-Content -Path $out -Encoding UTF8
Write-Output ('written lines=' + $L.Count)
