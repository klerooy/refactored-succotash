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
def hexd(rva, n=32):
    return " ".join("%02x" % x for x in b[off(rva):off(rva)+n])

def refs(target):
    out = []
    for nm, va, vs, rp, rs in secs:
        d = b[rp:rp+rs]
        for i in range(len(d) - 5):
            if d[i] in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", d, i + 1)[0]
                if (va + i + 5 + rel) & 0xFFFFFFFF == target:
                    out.append((nm, va + i, "call" if d[i] == 0xE8 else "jmp"))
    return out

print("refs to 0x7d5f20:", [(n, hex(x), k) for n, x, k in refs(0x7D5F20)])
print("refs to 0x9e4020:", [(n, hex(x), k) for n, x, k in refs(0x9E4020)])

# exports of interest, with SSN from their Zw stub
# parse export table
dd = opt + 112
exp_rva, exp_size = struct.unpack_from("<II", b, dd)
o = off(exp_rva)
nfun, nnam = struct.unpack_from("<II", b, o + 20)
afun, anam, aord = struct.unpack_from("<III", b, o + 28)
ofun, onam, oord = off(afun), off(anam), off(aord)
names = {}
for i in range(nnam):
    nr = struct.unpack_from("<I", b, onam + 4 * i)[0]
    no = off(nr)
    nm = b[no:b.index(b"\0", no)].decode()
    idx = struct.unpack_from("<H", b, oord + 2 * i)[0]
    names[nm] = struct.unpack_from("<I", b, ofun + 4 * idx)[0]

pairs = []
for zw in ("ZwQuerySystemInformation", "ZwCreateFile", "ZwClose", "ZwReadFile",
           "ZwOpenProcess", "ZwQuerySystemEnvironmentValueEx", "ZwWriteFile"):
    rva = names.get(zw)
    if rva is None:
        continue
    d = b[off(rva):off(rva)+40]
    ssn = None
    for k in range(3, 30):
        if d[k] == 0xB8:
            ssn = struct.unpack_from("<I", d, k + 1)[0]
            break
    nt = names.get("Nt" + zw[2:])  # ZwXxx -> NtXxx
    if ssn is not None and nt is not None:
        pairs.append((zw, ssn, nt))
print("pairs:", [(z, hex(s), hex(n)) for z, s, n in pairs])

best = []
for nm, va, vs, rp, rs in secs:
    d = b[rp:rp+rs]
    last = len(d) - 4 * 0x200
    for i in range(0, max(0, last), 4):
        score = 0
        for _z, ssn, nt in pairs:
            ent = struct.unpack_from("<i", d, i + 4 * ssn)[0]
            if ((va + i + (ent >> 4)) & 0xFFFFFFFF) == nt:
                score += 1
        if score >= 3:
            best.append((score, nm, va + i))
best.sort(reverse=True)
print("tables:", [(s, n, hex(t)) for s, n, t in best[:10]])
if best:
    s, nm, tbl = best[0]
    for _z, ssn, nt in pairs:
        ent = struct.unpack_from("<i", b, off(tbl) + 4 * ssn)[0]
        print("  ssn %#x -> %#x (want %#x)" % (ssn, (tbl + (ent >> 4)) & 0xFFFFFFFF, nt))
    for ssn in (0x16E, 0x1BC, 0x36):
        ent = struct.unpack_from("<i", b, off(tbl) + 4 * ssn)[0]
        t = (tbl + (ent >> 4)) & 0xFFFFFFFF
        print("  ssn %#x -> %#x %s" % (ssn, t, hexd(t, 40)))
