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

def hexd(rva, n=48):
    return " ".join("%02x" % x for x in b[off(rva):off(rva)+n])

# ---- exports ----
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

ORDER = sorted(names.items(), key=lambda kv: kv[1])
def owner(rva):
    lo, hi = 0, len(ORDER) - 1
    best = None
    for nm, r in ORDER:
        if r <= rva:
            best = (nm, r)
        else:
            break
    return best

KNOWN = {
    0x0F: 0x876420,   # NtClose
    0x06: 0x88D3F0,   # NtReadFile
    0x08: 0x8D95C0,   # NtWriteFile
    0x26: 0x925C90,   # NtOpenProcess
    0x55: 0x8896F0,   # NtCreateFile
    0x36: 0xA57160,   # NtQuerySystemInformation
}
QSI = KNOWN[0x36]

# ---- brute-force table base: candidate 0x36 entry value x -> B = qsi-(x>>4) ----
cands = {}
for nm, va, vs, rp, rs in secs:
    d = b[rp:rp+rs]
    for i in range(0, len(d) - 4, 4):
        x = struct.unpack_from("<i", d, i)[0]
        if (x & 0xF) > 0x10:
            continue
        B = (QSI - (x >> 4)) & 0xFFFFFFFFFFFFFFFF
        if not (0x200000 <= B < 0xC00000):
            continue
        key = B
        cands[key] = cands.get(key, 0) + 1

scored = []
for B, _n in cands.items():
    score = 0
    ok = True
    for ssn, want in KNOWN.items():
        try:
            oB = off(B)
        except KeyError:
            ok = False
            break
        if oB + 4 * ssn + 4 > len(b):
            ok = False
            break
        ent = struct.unpack_from("<i", b, oB + 4 * ssn)[0]
        t = (B + (ent >> 4)) & 0xFFFFFFFFFFFFFFFF
        if t == want:
            score += 1
    if ok and score >= 3:
        scored.append((score, B))
scored.sort(reverse=True)
print("table candidates:", [(s, hex(B)) for s, B in scored[:8]])
if not scored:
    raise SystemExit("no table")

score, B = scored[0]
oB = off(B)
print("chosen base rva %#x owner %s" % (B, owner(B)))

for ssn, want in KNOWN.items():
    ent = struct.unpack_from("<i", b, oB + 4 * ssn)[0]
    t = (B + (ent >> 4)) & 0xFFFFFFFFFFFFFFFF
    print("  ssn %#x -> %#x want %#x %s" % (ssn, t, want, "OK" if t == want else "BAD"))

for ssn, label in ((0x16E, "NtQuerySystemEnvironmentValueEx"),
                   (0x1BC, "NtSetSystemEnvironmentValueEx"),
                   (0x16D, "NtEnumerateSystemEnvironmentValuesEx")):
    ent = struct.unpack_from("<i", b, oB + 4 * ssn)[0]
    t = (B + (ent >> 4)) & 0xFFFFFFFFFFFFFFFF
    ow = owner(t)
    print("%s ssn %#x -> %#x owner %s" % (label, ssn, t, ow))
    print("   ", hexd(t, 64))

# ---- what is 0x7d5f20? ----
print("\n0x7d5f20 owner:", owner(0x7D5F20))
print("   ", hexd(0x7D5F20, 96))
# call target after the jz block
call_site = 0x7D5F20 + 0x33
rel = struct.unpack_from("<i", b, off(call_site) + 1)[0]
print("call@%#x -> %#x owner %s" % (call_site, call_site + 5 + rel, owner(call_site + 5 + rel)))
