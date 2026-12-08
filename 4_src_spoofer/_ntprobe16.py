import struct

path = r"C:\Windows\System32\ntoskrnl.exe"
img = open(path, "rb").read()
e = struct.unpack_from("<I", img, 0x3C)[0]
nsec = struct.unpack_from("<H", img, e + 6)[0]
optsz = struct.unpack_from("<H", img, e + 0x14)[0]
opt = e + 0x18
sec_off = opt + optsz
secs = []
for i in range(nsec):
    o = sec_off + i * 0x28
    nm = img[o:o+8].rstrip(b"\0").decode("latin1")
    vs, va, rs, ra = struct.unpack_from("<IIII", img, o + 8)
    secs.append((nm, va, vs, ra, rs))

def r2o(rva):
    for nm, va, vs, ra, rs in secs:
        if va <= rva < va + vs and rva - va < rs:
            return ra + (rva - va)
    return None

def sec_of(rva):
    for nm, va, vs, ra, rs in secs:
        if va <= rva < va + vs:
            return nm
    return "?"

# exception directory
erva, esz = struct.unpack_from("<II", img, opt + 0x70 + 8 * 3)
eo = r2o(erva)
pd = []
for i in range(esz // 12):
    s, end, ui = struct.unpack_from("<III", img, eo + i * 12)
    pd.append((s, end, ui))

def fn_start(rva):
    for s, end, ui in pd:
        if s <= rva < end:
            return s, end, ui
    return None

for t in (0x7D5F4D, 0x9E4046, 0x9E40AC):
    f = fn_start(t)
    print("call at %08X -> fn %s" % (t, ("%08X..%08X" % (f[0], f[1])) if f else "?"))
    if f:
        o = r2o(f[0])
        print("  head:", " ".join("%02X" % b for b in img[o:o+40]))

print()
print("=== worker 9E40AC body ===")
o = r2o(0x9E40AC)
for row in range(0, 0xC0, 16):
    print("  %08X  %s" % (0x9E40AC + row, " ".join("%02X" % b for b in img[o+row:o+row+16])))

print()
print("=== Nt-path function body ===")
f = fn_start(0x7D5F4D)
o = r2o(f[0])
ln = f[1] - f[0]
for row in range(0, min(ln, 0x120), 16):
    mark = "  <<<" if f[0] + row <= 0x7D5F4D < f[0] + row + 16 else ""
    print("  %08X  %s%s" % (f[0] + row, " ".join("%02X" % b for b in img[o+row:o+row+16]), mark))
