$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public class Dsk {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf,
        uint inLen, byte[] outBuf, uint outLen, out uint got, IntPtr ov);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);

    public static string Query(string path) {
        IntPtr h = CreateFileW(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == (IntPtr)(-1))
            return "open failed " + Marshal.GetLastWin32Error();
        byte[] q = new byte[12];
        byte[] o = new byte[4096];
        uint got;
        bool ok = DeviceIoControl(h, 0x2D1400, q, 12, o, 4096, out got, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        if (!ok) return "ioctl failed " + err;
        int size = BitConverter.ToInt32(o, 4);
        string model = Str(o, BitConverter.ToInt32(o, 16), size);
        if (model.Length == 0) model = Str(o, BitConverter.ToInt32(o, 12), size);
        string rev  = Str(o, BitConverter.ToInt32(o, 20), size);
        string ser  = Str(o, BitConverter.ToInt32(o, 24), size);
        return string.Format("got={0} size={1} model='{2}' rev='{3}' serial='{4}'",
                             got, size, model, rev, ser);
    }
    static string Str(byte[] b, int off, int size) {
        if (off <= 0 || off >= size || off >= b.Length) return "";
        int n = off;
        while (n < size && n < b.Length && b[n] != 0) n++;
        return Encoding.ASCII.GetString(b, off, n - off).Trim();
    }
}
'@
Add-Type -TypeDefinition $src

$paths = @(
    '\\.\PhysicalDrive0',
    '\\.\PhysicalDrive1',
    '\\.\GLOBALROOT\Device\Harddisk0\DR0',
    '\\.\GLOBALROOT\Device\Harddisk1\DR1',
    '\\.\C:',
    '\\.\D:'
)
foreach ($p in $paths) {
    try { "$p -> " + [Dsk]::Query($p) } catch { "$p -> EX " + $_.Exception.Message }
}
