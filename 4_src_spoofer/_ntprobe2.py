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

# find the KiServiceTable array: long run of u32 entries that decode into .text
def decode(tbl_rva, ent):
    rel = ent >> 4
    if ent & 0x80000000:
        rel -= 1 << 28
    return tbl_rva + rel

best = []
for nm, va, vs, ra, rs, ch in secs:
    if nm not in (".rdata", ".text", ".data"):
        continue
    o = 0
    limit = min(vs, rs) - 4
    while o < limit:
        rva = va + o
        off = ra + o
        run = 0
        j = 0
        while o + j * 4 + 4 <= min(vs, rs) and j < 1200:
            ent = struct.unpack_from("<I", img, off + j * 4)[0]
            if sec_of(decode(rva, ent)) == ".text":
                run += 1
            else:
                break
            j += 1
        if run >= 200:
            best.append((run, rva, nm))
            o += run * 4
        else:
            o += 4
best.sort(reverse=True)
print("top decode runs:")
for run, rva, nm in best[:10]:
    print("  run=%d rva=%08X in %s" % (run, rva, nm))

# Now locate a pointer to the best array inside writable sections.
for run, rva, nm in best[:3]:
    print("\ncandidates for table rva=%08X (run %d):" % (rva, run))
    hits = 0
    for snm, sva, svs, sra, srs, sch in secs:
        if not (sch & 0x80000000):
            continue
        n = min(svs, srs)
        for o in range(0, n - 0x20, 8):
            base = struct.unpack_from("<Q", img, sra + o)[0]
            if base != rva:
                continue
            lim = struct.unpack_from("<I", img, sra + o + 0x10)[0]
            par = struct.unpack_from("<Q", img, sra + o + 0x18)[0]
            print("  desc=%08X in %s count=%d par=%016X" % (sva + o, snm, lim, par))
            hits += 1
            if hits > 6:
                break
    if not hits:
        print("  no descriptor pointer found (table may be referenced by symbol only)")

# probe with ssn 0x16E using the largest run
if best:
    run, tbl, _ = best[0]
    toff = r2o(tbl)
    for s in (0x16E, 0x36, 0x17, 0x07):
        ent = struct.unpack_from("<I", img, toff + s * 4)[0]
        fn = decode(tbl, ent)
        foff = r2o(fn)
        print("\nssn=%#x ent=%08X fn=%08X sec=%s" % (s, ent, fn, sec_of(fn)))
        if foff is not None:
            print("  body:", " ".join("%02X" % b for b in img[foff:foff+32]))
