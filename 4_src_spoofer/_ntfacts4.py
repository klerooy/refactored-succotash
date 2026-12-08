import struct

P = r"C:\Windows\System32\ntoskrnl.exe"
b = open(P, "rb").read()
e = struct.unpack_from("<I", b, 0x3C)[0]
coff = e + 4
nsec = struct.unpack_from("<H", b, coff + 2)[0]
opt = coff + 20
sec_tab = opt + struct.unpack_from("<H", b, coff + 16)[0]
secs = []
for i in range(nsec):
    o = sec_tab + 40 * i
    nm = b[o:o+8].rstrip(b"\0").decode()
    vs, va, rs, rp = struct.unpack_from("<IIII", b, o + 8)
    secs.append((nm, va, vs, rp, rs))

def off(rva):
    for nm, va, vs, rp, rs in secs:
        if va <= rva < va + max(vs, rs):
            return rp + (rva - va)
    raise KeyError(hex(rva))

def hexd(rva, n=40):
    return " ".join("%02x" % x for x in b[off(rva):off(rva)+n])

print("0x7d5f20:", hexd(0x7D5F20, 48))
rva_worker = 0x200000 + (0x9610ac - 0x507000)
print("worker rva %#x:" % rva_worker, hexd(rva_worker, 48))

qsi = 0xA57160
SSN = 0x36
NX = 0x55
cands = []
for nm, va, vs, rp, rs in secs:
    d = b[rp:rp+rs]
    last = len(d) - 4 * (max(SSN, NX) + 1)
    for i in range(0, last, 4):
        tbl = va + i
        ent = struct.unpack_from("<i", d, i + 4 * SSN)[0]
        tgt = (tbl + (ent >> 4)) & 0xFFFFFFFF
        if abs(tgt - qsi) <= 0x20:
            e2 = struct.unpack_from("<i", d, i + 4 * NX)[0]
            t2 = (tbl + (e2 >> 4)) & 0xFFFFFFFF
            cands.append((tbl, tgt, t2, nm))
for tbl, tgt, t2, nm in cands[:20]:
    print("cand %s tbl=%#x qsi->%#x ntf->%#x %s" % (
        nm, tbl, tgt, t2, hexd(t2, 16) if 0x200000 <= t2 < 0xC00000 else ""))
print("count:", len(cands))
