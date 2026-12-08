$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public class UQ {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf,
        uint inLen, byte[] outBuf, uint outLen, out uint got, IntPtr ov);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);

    public static int Find(byte[] b, int len, byte[] pat) {
        for (int i = 0; i + pat.Length <= len; i++) {
            bool ok = true;
            for (int k = 0; k < pat.Length; k++) if (b[i+k] != pat[k]) { ok = false; break; }
            if (ok) return i;
        }
        return -1;
    }
    public static string Dump(string path, uint prop, string[] names, byte[][] pats) {
        IntPtr h = CreateFileW(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == (IntPtr)(-1)) return "open failed " + Marshal.GetLastWin32Error();
        byte[] q = new byte[12];
        BitConverter.GetBytes(prop).CopyTo(q, 0);
        byte[] o = new byte[8192];
        uint got;
        bool ok = DeviceIoControl(h, 0x2D1400, q, 12, o, 8192, out got, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        if (!ok) return string.Format("prop={0} FAIL {1}", prop, err);
        int n = (int)got;
        var sb = new StringBuilder();
        sb.AppendFormat("prop={0} got={1}", prop, n);
        for (int i = 0; i < pats.Length; i++) {
            int at = Find(o, n, pats[i]);
            sb.AppendFormat(" [{0}@{1}]", names[i], at >= 0 ? "0x" + at.ToString("x") : "none");
        }
        sb.AppendLine();
        for (int off = 0; off < n && off < 512; off += 32) {
            int m = Math.Min(32, n - off);
            sb.Append(off.ToString("x4"));
            sb.Append(' ');
            for (int i = 0; i < m; i++) sb.Append(o[off + i].ToString("x2"));
            sb.AppendLine();
        }
        return sb.ToString();
    }
}
'@
Add-Type -TypeDefinition $src

$names = @('wwBE','wwLE','vpd83','eui16BE','eui16LE','eui8BE','eui8LE')
$pats = @(
    [byte[]](0x58,0xCE,0x38,0xCE,0x00,0xEE,0x67,0x3C),
    [byte[]](0x3C,0x67,0xEE,0x00,0xCE,0x38,0xCE,0x58),
    [byte[]](0x00,0x83,0x00,0x0C,0x01,0x03,0x00,0x08,0x58,0xCE,0x38,0xCE,0x00,0xEE,0x67,0x3C),
    [byte[]](0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x70,0x7C,0x18,0xB1,0xFE,0xF5,0x25,0xA5),
    [byte[]](0xA5,0x25,0xF5,0xFE,0xB1,0x18,0x7C,0x70,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00),
    [byte[]](0x70,0x7C,0x18,0xB1,0xFE,0xF5,0x25,0xA5),
    [byte[]](0xA5,0x25,0xF5,0xFE,0xB1,0x18,0x7C,0x70)
)
foreach ($dev in @('\\.\C:','\\.\D:')) {
    foreach ($p in @(2,3)) {
        "$dev " + [UQ]::Dump($dev, [uint32]$p, $names, $pats)
    }
}
