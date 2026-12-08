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

text = next(s for s in secs if s[0] == ".text")
tva, tvs = text[1], text[2]
tend = tva + tvs
ssns = (0x07, 0x17, 0x36, 0x16E)

def sgn(x, bits):
    m = 1 << (bits - 1)
    return (x & (m - 1)) - (x & m)

results = []
for nm, va, vs, ra, rs, ch in secs:
    if rs == 0:
        continue
    n = min(vs, rs)
    if n < 0x1000:
        continue
    # candidate table must have room for ssn 0x16E
    for o in range(0, n - 4 * (max(ssns) + 1), 4):
        P = va + o
        off0 = ra + o
        ok = True
        for f in range(3):
            good = 0
            for s in ssns:
                ent = struct.unpack_from("<I", img, off0 + s * 4)[0]
                if f == 0:
                    fn = P + sgn(ent >> 4, 28)
                elif f == 1:
                    fn = P + sgn(ent, 32)
                else:
                    fn = P + sgn(ent >> 2, 30)
                if tva <= fn < tend:
                    fo = r2o(fn)
                    if fo is not None:
                        b = img[fo]
                        if b in (0x48, 0x4C, 0x40, 0x8B, 0x89, 0xE9, 0xC3, 0xCC, 0xF3, 0x57, 0x53, 0x55, 0x56, 0x41):
                            good += 1
            if good == len(ssns):
                fnl = []
                for s in ssns:
                    ent = struct.unpack_from("<I", img, off0 + s * 4)[0]
                    fn = P + (sgn(ent >> 4, 28) if f == 0 else (sgn(ent, 32) if f == 1 else sgn(ent >> 2, 30)))
                    fnl.append(fn)
                results.append((f, P, nm, fnl))
                break

print("candidates:", len(results))
for f, P, nm, fnl in results[:20]:
    print("\nformula=%d table=%08X in %s" % (f, P, nm))
    for s, fn in zip(ssns, fnl):
        fo = r2o(fn)
        body = " ".join("%02X" % b for b in img[fo:fo+20]) if fo is not None else "?"
        print("  ssn=%#x -> %08X sec=%s  %s" % (s, fn, sec_of(fn), body))
    # count how many of the first 0x200 entries decode into .text
    cnt = 0
    for s in range(0x200):
        ent = struct.unpack_from("<I", img, r2o(P) + s * 4)[0] if r2o(P) is not None else 0
        fn = P + (sgn(ent >> 4, 28) if f == 0 else (sgn(ent, 32) if f == 1 else sgn(ent >> 2, 30)))
        if tva <= fn < tend:
            cnt += 1
    print("  decode straight: %d/512" % cnt)
