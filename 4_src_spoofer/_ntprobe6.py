import struct

path = r"C:\Windows\System32\ntoskrnl.exe"
img = open(path, "rb").read()
e = struct.unpack_from("<I", img, 0x3C)[0]
nsec = struct.unpack_from("<H", img, e + 6)[0]
optsz = struct.unpack_from("<H", img, e + 0x14)[0]
opt = e + 0x18
magic = struct.unpack_from("<H", img, opt)[0]
ddoff = opt + (0x70 if magic == 0x20B else 0x60)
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

rel_rva = struct.unpack_from("<I", img, ddoff + 5 * 8)[0]
rel_size = struct.unpack_from("<I", img, ddoff + 5 * 8 + 4)[0]
print("reloc rva=%08X size=%08X" % (rel_rva, rel_size))
ro = r2o(rel_rva)
end = ro + rel_size
cands = []
while ro < end:
    page = struct.unpack_from("<I", img, ro)[0]
    blk = struct.unpack_from("<I", img, ro + 4)[0]
    if blk < 8:
        break
    n = (blk - 8) // 2
    for i in range(n):
        ent = struct.unpack_from("<H", img, ro + 8 + i * 2)[0]
        typ = ent >> 12
        if typ != 10:  # IMAGE_REL_BASED_DIR64
            continue
        rva = page + (ent & 0xFFF)
        off = r2o(rva)
        if off is None:
            continue
        val = struct.unpack_from("<Q", img, off)[0]
        print("reloc @%08X (%s) -> %016X" % (rva, sec_of(rva), val))
    ro += blk

print("\nsearching .data for descriptor-like structures")
for nm, va, vs, ra, rs, ch in secs:
    if not (ch & 0x80000000) or rs == 0:
        continue
    n = min(vs, rs)
    for o in range(0, n - 0x20, 8):
        base = struct.unpack_from("<Q", img, ra + o)[0]
        rva = base - 0x140000000
        if not (0x1000 <= rva < 0x1400000):
            continue
        if sec_of(rva) not in (".rdata", ".text", "PAGEDATA", ".data"):
            continue
        lim = struct.unpack_from("<I", img, ra + o + 0x10)[0]
        if not (0x100 <= lim <= 0x600):
            continue
        print("desc? %08X in %s base=%08X (%s) count=%d" %
              (va + o, nm, rva, sec_of(rva), lim))
