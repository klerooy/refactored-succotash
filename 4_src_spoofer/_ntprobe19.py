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

for t in (0x448360, 0x544740, 0x9E4700, 0x9E5358):
    print("\ncallers of %08X (%s):" % (t, sec_of(t)))
    seen = {}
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
            key = ("%08X" % f[0]) if f else "?"
            if key not in seen:
                seen[key] = []
            seen[key].append("%08X" % crva)
    for k in list(seen)[:12]:
        print("  fn %s  calls %s" % (k, ", ".join(seen[k][:6])))
