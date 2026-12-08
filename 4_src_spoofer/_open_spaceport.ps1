$ErrorActionPreference = 'Continue'
foreach ($mode in @('ReadWrite','Read')) {
    try {
        $fs = [System.IO.File]::Open('\\.\Spaceport', 'Open', $mode, 'ReadWrite')
        "OPEN_OK mode=$mode handle=$($fs.SafeFileHandle.DangerousGetHandle())"
        $fs.Close()
    } catch {
        "OPEN_FAIL mode=$mode : $($_.Exception.Message)"
    }
}
try {
    $dev = [System.IO.File]::Open('\\.\PhysicalDrive0', 'Open', 'Read', 'ReadWrite')
    "PD0_OK"
    $dev.Close()
} catch {
    "PD0_FAIL: $($_.Exception.Message)"
}
