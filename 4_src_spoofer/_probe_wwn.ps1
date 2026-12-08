$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public class UQ2 {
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
        for (int off = 0; off < n && off < 320; off += 32) {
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

$names = @('realWWN_BE','realWWN_LE','fakeWWN_BE','fakeWWN_LE','fakeHexAscii','realHexAscii')
$pats = @(
    [byte[]](0x58,0xCE,0x38,0xCE,0x00,0xEE,0x67,0x3C),
    [byte[]](0x3C,0x67,0xEE,0x00,0xCE,0x38,0xCE,0x58),
    [byte[]](0x52,0x7E,0x5F,0xD3,0x0F,0xE7,0x01,0x89),
    [byte[]](0x89,0x01,0xE7,0x0F,0xD3,0x5F,0x7E,0x52),
    [byte[]](0x35,0x32,0x37,0x45,0x35,0x46,0x44,0x33),
    [byte[]](0x35,0x38,0x43,0x45,0x33,0x38,0x43,0x45)
)
foreach ($p in @(1,2,3)) {
    "D: " + [UQ2]::Dump('\\.\D:', [uint32]$p, $names, $pats)
}
