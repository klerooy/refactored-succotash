$src = @'
using System;
using System.Runtime.InteropServices;

public static class Sp {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr sec, uint dispo, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inb,
        int inlen, byte[] outb, int outlen, out int ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);

    public const uint GENERIC_READ = 0x80000000;
    public const uint GENERIC_WRITE = 0x40000000;
    public const uint OPEN_EXISTING = 3;
    public const uint FILE_ATTRIBUTE_NORMAL = 0x80;
    public const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;

    public static string Dump(byte[] b, int n) {
        var sb = new System.Text.StringBuilder();
        for (int i = 0; i < n; i += 16) {
            sb.Append(i.ToString("x4")).Append(' ');
            for (int k = 0; k < 16 && i + k < n; k++)
                sb.Append(b[i + k].ToString("x2")).Append(' ');
            sb.Append(' ');
            for (int k = 0; k < 16 && i + k < n; k++) {
                byte c = b[i + k];
                sb.Append(c >= 0x20 && c < 0x7f ? (char)c : '.');
            }
            sb.AppendLine();
        }
        return sb.ToString();
    }

    public static void Query(string path, uint prop) {
        IntPtr h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 3, IntPtr.Zero,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        if (h == (IntPtr)(long)-1) {
            Console.WriteLine("open " + path + " failed err=" + Marshal.GetLastWin32Error());
            return;
        }
        byte[] inb = new byte[8];
        BitConverter.GetBytes(prop).CopyTo(inb, 0);   // PropertyId
        BitConverter.GetBytes(0).CopyTo(inb, 4);      // QueryType = PropertyStandardQuery
        byte[] outb = new byte[8192];
        int ret = 0;
        bool ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, inb, 8,
                                  outb, outb.Length, out ret, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        Console.WriteLine(string.Format("{0} prop={1} ok={2} ret={3} err={4}",
                          path, prop, ok, ret, err));
        if (ok && ret > 0) {
            Console.WriteLine(Dump(outb, Math.Min(ret, 512)));
            // print the descriptor header fields when it looks like one
            if (ret >= 36) {
                Console.WriteLine(string.Format(
                    "Version={0} Size={1} VendorOff={2} ProdOff={3} RevOff={4} SerOff={5} BusType={6}",
                    BitConverter.ToUInt32(outb,0), BitConverter.ToUInt32(outb,4),
                    BitConverter.ToUInt32(outb,12), BitConverter.ToUInt32(outb,16),
                    BitConverter.ToUInt32(outb,20), BitConverter.ToUInt32(outb,24),
                    BitConverter.ToUInt32(outb,28)));
            }
        }
        CloseHandle(h);
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
[Sp]::Query('\\.\Spaceport', 0)
[Sp]::Query('\\.\Spaceport', 2)
[Sp]::Query('\\.\Spaceport', 3)
[Sp]::Query('\\.\Spaceport', 5)
[Sp]::Query('\\.\PhysicalDrive0', 3)
