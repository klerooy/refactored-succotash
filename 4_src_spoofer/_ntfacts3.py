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
    name = b[o:o+8].rstrip(b"\0").decode()
    vsize, va, rsize, rptr = struct.unpack_from("<IIII", b, o + 8)
    secs.append((name, va, vsize, rptr, rsize))

def off(rva):
    for name, va, vs, rp, rs in secs:
        if va <= rva < va + max(vs, rs):
            return rp + (rva - va)
    raise KeyError(hex(rva))

def hexd(rva, n=48):
    return " ".join("%02x" % x for x in b[off(rva):off(rva)+n])

qsi_nt = 0xA57160
SSN_QSI = 0x36
SSN_ENV = 0x16E

hits = []
for name, va, vs, rp, rs in secs:
    d = b[rp:rp+rs]
    for i in range(0, len(d) - 4, 4):
        tbl = va + i
        ent = struct.unpack_from("<i", d, i)[0]
        tgt = (tbl + (ent >> 4)) & 0xFFFFFFFF
        if tgt == qsi_nt:
            hits.append(tbl)
print("KiServiceTable candidates:", [hex(x) for x in hits])

for tbl in hits:
    o = off(tbl)
    for ssn, nm in ((SSN_QSI, "qsi"), (SSN_ENV, "env")):
        ent = struct.unpack_from("<i", b, o + 4 * ssn)[0]
        tgt = (tbl + (ent >> 4)) & 0xFFFFFFFF
        print("  %s ssn %#x -> %#x" % (nm, ssn, tgt))
    ent = struct.unpack_from("<i", b, o + 4 * SSN_ENV)[0]
    tgt = (tbl + (ent >> 4)) & 0xFFFFFFFF
    print("  env prologue:", hexd(tgt, 40))
    # neighbours
    for s in range(SSN_ENV - 2, SSN_ENV + 3):
        ent = struct.unpack_from("<i", b, o + 4 * s)[0]
        print("    ssn %#x -> %#x" % (s, (tbl + (ent >> 4)) & 0xFFFFFFFF))

# does the g_efi_worker pattern exist anywhere?
wk = bytes.fromhex("48895C240848896C24104889742418574883EC20" "0FB739488BF1B940000000")
idx = b.find(wk)
print("worker pattern file offset:", hex(idx) if idx >= 0 else "absent")
# look for the tail used by the sig
tail = bytes.fromhex("833D0000000002418BF1498BD8488BEA")
import re
pat = re.compile(b"\x83\x3D....\x02\x41\x8B\xF1\x49\x8B\xD8\x48\x8B\xEA", re.S)
print("sig-tail matches:", [hex(rva) for rva in []])
for name, va, vs, rp, rs in secs:
    d = b[rp:rp+rs]
    for m in pat.finditer(d):
        print("  tail at rva %#x" % (va + m.start()))
