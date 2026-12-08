$ErrorActionPreference = 'Stop'
foreach ($sig in @('DSDT','FACP','APIC','HPET','IVRS','WAET','DMAR')) {
  $base = "HKLM:\HARDWARE\ACPI\$sig"
  if (-not (Test-Path $base)) { "$sig : no key"; continue }
  Get-ChildItem $base -Recurse | ForEach-Object {
    $k = $_
    foreach ($n in $k.GetValueNames()) {
      $v = $k.GetValue($n)
      $len = -1
      $head = ''
      if ($v -is [byte[]]) {
        $len = $v.Length
        $m = [Math]::Min(8, $v.Length)
        $head = [System.Text.Encoding]::ASCII.GetString($v, 0, $m)
      }
      $k.Name + ' [' + $n + '] kind=' + $k.GetValueKind($n) + ' len=' + $len + ' head=' + $head
    }
  }
}
