$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public class QP {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf,
        uint inLen, byte[] outBuf, uint outLen, out uint got, IntPtr ov);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);

    static int Find(byte[] b, int len, byte[] pat) {
        for (int i = 0; i + pat.Length <= len; i++) {
            bool ok = true;
            for (int k = 0; k < pat.Length; k++) if (b[i+k] != pat[k]) { ok = false; break; }
            if (ok) return i;
        }
        return -1;
    }
    static string Hex(byte[] b, int off, int n) {
        var sb = new StringBuilder();
        for (int i = off; i < off + n && i < b.Length; i++) sb.Append(b[i].ToString("x2"));
        return sb.ToString();
    }
    public static string Run(string path, uint prop, string[] needles, byte[][] pats) {
        IntPtr h = CreateFileW(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == (IntPtr)(-1)) return "open failed " + Marshal.GetLastWin32Error();
        byte[] q = new byte[12];
        BitConverter.GetBytes(prop).CopyTo(q, 0);   // PropertyId
        BitConverter.GetBytes(0u).CopyTo(q, 4);     // PropertyStandardQuery
        byte[] o = new byte[8192];
        uint got;
        bool ok = DeviceIoControl(h, 0x2D1400, q, 12, o, 8192, out got, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        if (!ok) return string.Format("prop={0} FAIL {1}", prop, err);
        int n = (int)got;
        var sb = new StringBuilder();
        sb.AppendFormat("prop={0} got={1} size={2}", prop, n, BitConverter.ToInt32(o, 4));
        for (int i = 0; i < needles.Length; i++) {
            var pb = Encoding.ASCII.GetBytes(needles[i]);
            int at = Find(o, n, pb);
            if (at >= 0) sb.AppendFormat(" [{0}@{1:x}]", needles[i], at);
        }
        for (int i = 0; i < pats.Length; i++) {
            int at = Find(o, n, pats[i]);
            if (at >= 0) sb.AppendFormat(" [bin{0}@{1:x}]", i, at);
        }
        sb.Append(" head=" + Hex(o, 0, 40));
        return sb.ToString();
    }
}
'@
Add-Type -TypeDefinition $src

# Real identity of this machine and the journal's fake identity from this boot.
$needles = @('98TB7533K4FP','TOSHIBA-TR200','0000_0000_0000_0000_707C_18B1_FEF5_25A5',
             'eui.0000000000000000707C18B1FEF525A5','47AP0390E6FW','TOSHIBA-TR244',
             '25E3_30DD_E166_E115_6190_0FFA_24A1_B74B')
# Binary forms: EUI64 as rendered (big endian) and as raw NVMe NGUID (little endian).
$euiBE = [byte[]](0x70,0x7C,0x18,0xB1,0xFE,0xF5,0x25,0xA5)
$euiLE = [byte[]](0xA5,0x25,0xF5,0xFE,0xB1,0x18,0x7C,0x70)
$pats = @($euiBE, $euiLE)

$props = @(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20)
foreach ($p in $props) {
    foreach ($dev in @('\\.\C:','\\.\D:')) {
        try { "$dev " + [QP]::Run($dev, [uint32]$p, $needles, $pats) }
        catch { "$dev prop=$p EX " + $_.Exception.Message }
    }
}
