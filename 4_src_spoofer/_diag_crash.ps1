$ErrorActionPreference = 'SilentlyContinue'
$dst = 'C:\Users\adm\Downloads\RobRunCheat-main\4_src_spoofer\crashdiag'
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item 'C:\Windows\Minidump\*.dmp' $dst -Force
Get-ChildItem 'C:\ProgramData\Microsoft\Windows\WER\ReportQueue' -Directory |
    Where-Object { $_.Name -like 'Kernel_*' } |
    ForEach-Object {
        $n = Join-Path $dst $_.Name
        New-Item -ItemType Directory -Force $n | Out-Null
        Copy-Item (Join-Path $_.FullName '*') $n -Force -Recurse
    }
Get-WinEvent -FilterHashtable @{LogName='System'; Id=1001} -MaxEvents 8 |
    Format-List TimeCreated,Message | Out-File (Join-Path $dst 'events1001.txt') -Width 300
Get-WinEvent -FilterHashtable @{LogName='System'; Id=41} -MaxEvents 8 |
    Format-List TimeCreated,Message | Out-File (Join-Path $dst 'events41.txt') -Width 300
Get-ChildItem 'C:\Windows\LiveKernelReports' -Recurse -File |
    Select-Object FullName,Length,LastWriteTime |
    Out-File (Join-Path $dst 'livekernel.txt') -Width 300
'done' | Out-File (Join-Path $dst 'done.txt')
