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
    ch = struct.unpack_from("<I", img, o + 0x24)[0]
    secs.append((nm, va, vs, ra, rs, ch))

def r2o(rva):
    for nm, va, vs, ra, rs, ch in secs:
        if va <= rva < va + vs and rva - va < rs:
            return ra + (rva - va)
    return None

def sec_of(rva):
    for nm, va, vs, ra, rs, ch in secs:
        if va <= rva < va + vs:
            return nm
    return "?"

cands = [(0xE09BA0, 0x3A7D0, 512), (0xE09FB8, 0x3A870, 332), (0xE09FD0, 0x3A8E0, 452)]
ssns = [0x07, 0x17, 0x36, 0x16E]

for desc, tbl, cnt in cands:
    print("\n=== desc=%08X table=%08X count=%d (%s) ===" % (desc, tbl, cnt, sec_of(tbl)))
    toff = r2o(tbl)
    if toff is None:
        print("table not in raw")
        continue
    print("first 8 entries:", " ".join("%08X" % struct.unpack_from("<I", img, toff + i*4)[0] for i in range(8)))
    for s in ssns:
        if s >= cnt:
            print("  ssn %#x out of range" % s)
            continue
        ent = struct.unpack_from("<I", img, toff + s * 4)[0]
        rel = ent >> 4
        if ent & 0x80000000:
            rel -= 1 << 28
        fn = tbl + rel
        fo = r2o(fn)
        print("  ssn=%#x ent=%08X -> %08X (%s) %s" % (
            s, ent, fn, sec_of(fn),
            " ".join("%02X" % b for b in img[fo:fo+32]) if fo else "?"))
