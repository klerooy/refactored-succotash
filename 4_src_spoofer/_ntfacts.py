import struct, sys

P = r"C:\Windows\System32\ntoskrnl.exe"
b = open(P, "rb").read()

e_lfanew = struct.unpack_from("<I", b, 0x3C)[0]
assert b[e_lfanew:e_lfanew+4] == b"PE\0\0"
coff = e_lfanew + 4
nsec = struct.unpack_from("<H", b, coff + 2)[0]
opt = coff + 20
magic = struct.unpack_from("<H", b, opt)[0]
assert magic == 0x20B, hex(magic)
size_image = struct.unpack_from("<I", b, opt + 56)[0]
base = struct.unpack_from("<Q", b, opt + 24)[0]
sec_tab = opt + struct.unpack_from("<H", b, coff + 16)[0]
secs = []
for i in range(nsec):
    o = sec_tab + 40 * i
    name = b[o:o+8].rstrip(b"\0").decode()
    vsize, va, rsize, rptr = struct.unpack_from("<IIII", b, o + 8)
    secs.append((name, va, vsize, rptr, rsize))
print("sections:", [(s[0], hex(s[1]), hex(s[2]), hex(s[4])) for s in secs])

def rva2off(rva):
    for name, va, vs, rp, rs in secs:
        if va <= rva < va + max(vs, rs):
            return rp + (rva - va)
    return None

dd = opt + 112
exp_rva, exp_size = struct.unpack_from("<II", b, dd)

def exports():
    out = {}
    off = rva2off(exp_rva)
    nfun, nnam = struct.unpack_from("<II", b, off + 20)
    afun, anam, aord = struct.unpack_from("<III", b, off + 28)
    ofun = rva2off(afun); onam = rva2off(anam); oord = rva2off(aord)
    for i in range(nnam):
        nr = struct.unpack_from("<I", b, onam + 4 * i)[0]
        o = rva2off(nr)
        nm = b[o:b.index(b"\0", o)].decode()
        idx = struct.unpack_from("<H", b, oord + 2 * i)[0]
        out[nm] = struct.unpack_from("<I", b, ofun + 4 * idx)[0]
    return out

ex = exports()
def e(nm):
    return ex.get(nm)

for nm in ("ZwQuerySystemEnvironmentValueEx", "ZwSetSystemEnvironmentValueEx",
           "ZwQuerySystemInformation", "NtQuerySystemInformation",
           "ExGetSystemFirmwareTable", "ExGetFirmwareEnvironmentVariable",
           "NtQuerySystemEnvironmentValueEx",
           "ExEnumerateSystemFirmwareTables"):
    print("%-38s %s" % (nm, hex(e(nm)) if e(nm) else "absent"))

def stub_ssn(rva):
    o = rva2off(rva)
    d = b[o:o+24]
    # 4C 8B D1 B8 <ssn32>
    for k in range(0, 12):
        if d[k] == 0xB8:
            return struct.unpack_from("<I", d, k + 1)[0], d
    return None, d

for nm in ("ZwQuerySystemEnvironmentValueEx", "ZwQuerySystemInformation"):
    ssn, d = stub_ssn(e(nm))
    print("%s stub ssn=%s bytes=%s" % (nm, hex(ssn) if ssn is not None else None, d[:16].hex()))

# byte signature for the Nt EFI worker
sig = bytes.fromhex("48895C2408 48896C2410 4889742418 57 4883EC30 833D00000000 02 418BF1 498BD8 488BEA".replace(" ", ""))
msk = bytes([1]*16 + [1,1,1,1,1] + [1,1,1,1] + [1] + [1,1,1,1] + [1,1,1,1,1] + [0,0,0,0] + [1] + [1,1,1] + [1,1,1] + [1,1,1])

def matches(data):
    res = []
    n = len(sig)
    for i in range(0, len(data) - n):
        ok = True
        for j in range(n):
            if msk[j] and data[i+j] != sig[j]:
                ok = False; break
        if ok:
            res.append(i)
    return res

# search only executable sections by RVA
hits = []
for name, va, vs, rp, rs in secs:
    if not (name.startswith(".text") or name == "PAGE" or "text" in name):
        continue
    seg = b[rp:rp+rs]
    for i in matches(seg):
        hits.append(va + i)
print("sig hits (rva):", [hex(x) for x in hits])

nt_export = e("NtQuerySystemInformation")
# find all E8 rel32 references to a given target rva inside image
def refs_to(target):
    out = []
    for name, va, vs, rp, rs in secs:
        seg = b[rp:rp+rs]
        for i in range(len(seg) - 5):
            if seg[i] == 0xE8:
                rel = struct.unpack_from("<i", seg, i + 1)[0]
                if va + i + 5 + rel == target:
                    out.append(va + i)
    return out

for nm in ("ExGetSystemFirmwareTable", "ExGetFirmwareEnvironmentVariable"):
    t = e(nm)
    print("call refs to %s (%s): %s" % (nm, hex(t), [hex(x) for x in refs_to(t)][:20]))
