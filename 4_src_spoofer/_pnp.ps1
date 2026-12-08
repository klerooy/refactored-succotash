$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path $PSScriptRoot 'pnp.txt'
$lines = New-Object System.Collections.Generic.List[string]
function Add-Line([string]$s) { $lines.Add($s) }

Add-Line '=== disk class devices ==='
foreach ($d in (Get-PnpDevice -Class Disk)) {
    Add-Line ('--- ' + $d.InstanceId + '   status=' + $d.Status + ' friendlyname=' + $d.FriendlyName)
    foreach ($k in @('DEVPKEY_Device_FriendlyName','DEVPKEY_Device_DeviceDesc','DEVPKEY_Device_BusReportedDeviceDesc','DEVPKEY_Device_SerialNumber','DEVPKEY_Device_Model','DEVPKEY_Device_HardwareIds','DEVPKEY_Device_Parent','DEVPKEY_Device_LocationInfo')) {
        $p = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName $k
        if ($p) { Add-Line ('    ' + $k + ' = ' + ($p.Data -join ' | ')) }
    }
    $sub = 'HKLM:\SYSTEM\CurrentControlSet\Enum\' + $d.InstanceId
    Add-Line ('    [reg] ' + $sub)
    $item = Get-ItemProperty -Path $sub
    if ($item) { foreach ($n in ($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) { Add-Line ('        ' + $n.Name + ' = ' + $n.Value) } }
    $dp = $sub + '\Device Parameters'
    $item2 = Get-ItemProperty -Path $dp
    if ($item2) { Add-Line ('    [reg] ' + $dp); foreach ($n in ($item2.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) { Add-Line ('        ' + $n.Name + ' = ' + $n.Value) } }
    $dp2 = $sub + '\Device Parameters\Disk'
    $item3 = Get-ItemProperty -Path $dp2
    if ($item3) { Add-Line ('    [reg] ' + $dp2); foreach ($n in ($item3.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) { Add-Line ('        ' + $n.Name + ' = ' + $n.Value) } }
}

Add-Line ''
Add-Line '=== registry string search ==='
foreach ($pat in @('707C18B1FEF525A5','2Q032LAA6ETT','58CE38CE00EE673C','XPG GAMMIX S70','TOSHIBA-TR200')) {
    Add-Line ('--- pattern ' + $pat)
    foreach ($root in @('HKLM\SYSTEM\CurrentControlSet\Enum','HKLM\SYSTEM\CurrentControlSet\Services','HKLM\SYSTEM\CurrentControlSet\Control','HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion')) {
        $r = & reg.exe query $root /f $pat /s /d 2>$null
        if ($LASTEXITCODE -eq 0) { Add-Line ('    [' + $root + ']'); foreach ($l in $r) { Add-Line ('      ' + $l) } }
    }
}

Add-Line ''
Add-Line '=== MSFT_Disk / MSFT_PhysicalDisk selected fields ==='
Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_Disk | ForEach-Object { Add-Line ('Disk ' + $_.Number + ' Path=' + $_.Path + ' Serial=' + $_.SerialNumber + ' UniqueId=' + $_.UniqueId + ' Model=' + $_.Model + ' Firmware=' + $_.FirmwareVersion + ' Location=' + $_.Location) }
Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk | ForEach-Object { Add-Line ('Phys ' + $_.DeviceId + ' UniqueId=' + $_.UniqueId + ' SN=' + $_.SerialNumber + ' AdapterSN=' + $_.AdapterSerialNumber + ' Media=' + $_.MediaType + ' Bus=' + $_.BusType + ' Usage=' + $_.Usage + ' SupportedUsages=' + ($_.SupportedUsages -join ',') + ' PhysicalLocation=' + $_.PhysicalLocation) }

$lines | Set-Content -Path $out -Encoding UTF8
Write-Output ('written ' + $out + ' lines=' + $lines.Count)
