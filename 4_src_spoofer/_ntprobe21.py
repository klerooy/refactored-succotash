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

erva, esz = struct.unpack_from("<II", img, opt + 0x70 + 8 * 3)
eo = r2o(erva)
pd = []
for i in range(esz // 12):
    s, end, ui = struct.unpack_from("<III", img, eo + i * 12)
    pd.append((s, end, ui))

def fn_of(rva):
    for s, end, ui in pd:
        if s <= rva < end:
            return s, end
    return None

def callers(t, label=""):
    print("\ncallers of %08X %s" % (t, label))
    for nm, va, vs, ra, rs in secs:
        if nm not in (".text", "PAGE", "POOLCODE", "INIT"):
            continue
        n = min(vs, rs)
        for i in range(0, n - 5):
            if img[ra+i] != 0xE8:
                continue
            rel = struct.unpack_from("<i", img, ra+i+1)[0]
            crva = va + i
            if crva + 5 + rel != t:
                continue
            f = fn_of(crva)
            print("  call %08X  fn %s" % (crva, ("%08X..%08X" % f) if f else "?"))

callers(0x7CE9D0, "ExGetSystemFirmwareTable")

f = fn_of(0x7CE955)
print("\ncontaining function of 7CE955: %s (%s)" % (f, sec_of(f[0])))
o = r2o(f[0])
for row in range(0, min(f[1]-f[0], 0x90), 16):
    print("  %08X  %s" % (f[0]+row, " ".join("%02X" % b for b in img[o+row:o+row+16])))
