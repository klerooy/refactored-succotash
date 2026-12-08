$ErrorActionPreference = 'Continue'
$log = Join-Path $PSScriptRoot 'clean_phantom2.txt'
"==== start ====" | Out-File $log -Encoding utf8

$inst = 'SCSI\DISK&VEN_&PROD_TOSHIBA-TR246\5&221BABA8&0&030000'
"pnputil remove-device:" | Out-File $log -Append -Encoding utf8
$o = & pnputil.exe /remove-device "$inst" 2>&1
$o | Out-File $log -Append -Encoding utf8
"pnputil exit=$LASTEXITCODE" | Out-File $log -Append -Encoding utf8

$p = 'SYSTEM\CurrentControlSet\Enum\SCSI\Disk&Ven_&Prod_TOSHIBA-TR246'
$base = [Microsoft.Win32.Registry]::LocalMachine
$exists = $null -ne $base.OpenSubKey($p)
"key exists before=$exists" | Out-File $log -Append -Encoding utf8

if ($exists) {
    try {
        $k = $base.OpenSubKey($p,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::TakeOwnership)
        $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl.SetOwner($me)
        $k.SetAccessControl($acl)
        $k.Close()
        "owner taken: $($me.Value)" | Out-File $log -Append -Encoding utf8

        $k = $base.OpenSubKey($p,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::ChangePermissions)
        $acl = $k.GetAccessControl()
        $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
            $me, 'FullControl', 'ContainerInherit', 'None', 'Allow')
        $acl.SetAccessRule($rule)
        $k.SetAccessControl($acl)
        $k.Close()
        "full control granted" | Out-File $log -Append -Encoding utf8

        $base.DeleteSubKeyTree($p)
        "DeleteSubKeyTree ok" | Out-File $log -Append -Encoding utf8
    } catch {
        "ERR " + $_.Exception.GetType().FullName + ": " + $_.Exception.Message | Out-File $log -Append -Encoding utf8
    }
}

"key exists after=$($null -ne $base.OpenSubKey($p))" | Out-File $log -Append -Encoding utf8
"--- SCSI keys now ---" | Out-File $log -Append -Encoding utf8
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\SCSI' | Select-Object -ExpandProperty PSChildName |
    Out-File $log -Append -Encoding utf8
Get-PnpDevice -Class DiskDrive -ErrorAction SilentlyContinue |
    Select-Object Status,Present,InstanceId | Format-Table -AutoSize | Out-String -Width 140 |
    Out-File $log -Append -Encoding utf8
"==== done ====" | Out-File $log -Append -Encoding utf8
