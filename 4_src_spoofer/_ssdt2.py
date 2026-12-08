import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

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
    ch = struct.unpack_from("<I", b, o + 36)[0]
    secs.append((nm, va, vs, rp, rs, ch))
def off(rva):
    for nm, va, vs, rp, rs, ch in secs:
        if va <= rva < va + max(vs, rs):
            return rp + (rva - va)
    raise KeyError(hex(rva))
def hexd(rva, n=48):
    return " ".join("%02x" % x for x in b[off(rva):off(rva)+n])

# exports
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
    best = None
    for nm, r in ORDER:
        if r <= rva:
            best = (nm, r)
        else:
            break
    return best

QSI = 0xA57160
print("=== descriptor scan ===")
found = []
for nm, va, vs, rp, rs, ch in secs:
    if not (ch & 0x80000000):
        continue
    d = b[rp:rp+rs]
    for i in range(0, len(d) - 0x40, 8):
        tbl = struct.unpack_from("<Q", d, i)[0]
        if not (0x200000 <= tbl < 0xC00000):
            continue
        lim = struct.unpack_from("<I", d, i + 0x10)[0]
        par = struct.unpack_from("<Q", d, i + 0x18)[0]
        if not (0x100 <= lim <= 0x1000):
            continue
        if par and not (0x200000 <= par < 0xC00000):
            continue
        if tbl + 4 * 0x36 + 4 > 0xC00000:
            continue
        ent = struct.unpack_from("<i", b, off(tbl) + 4 * 0x36)[0]
        t = (tbl + (ent >> 4)) & 0xFFFFFFFFFFFFFFFF
        if t == QSI:
            found.append((nm, va + i, tbl, lim, par))
print("descriptors:", [(n, hex(r), hex(t), l, hex(pp)) for n, r, t, l, pp in found])
if not found:
    # maybe table base convention is different: dump the entry anyway for a few
    raise SystemExit("no descriptor")

nm, rd, tbl, lim, par = found[0]
print("chosen entry rva %#x table rva %#x lim %#x argtable %#x" % (rd, tbl, lim, par))
ENT = {
    0x0F: "NtClose", 0x06: "NtReadFile", 0x08: "NtWriteFile",
    0x26: "NtOpenProcess", 0x55: "NtCreateFile", 0x36: "NtQuerySystemInformation",
    0x16E: "NtQuerySystemEnvironmentValueEx", 0x1BC: "NtSetSystemEnvironmentValueEx",
    0x16D: "NtEnumerateSystemEnvironmentValuesEx",
}
for ssn, lab in ENT.items():
    ent = struct.unpack_from("<i", b, off(tbl) + 4 * ssn)[0]
    t = (tbl + (ent >> 4)) & 0xFFFFFFFFFFFFFFFF
    print("  %-36s ssn %#5x -> %#x  owner %s  argcnt %d" % (lab, ssn, t, owner(t), ent & 0xF))
    print("      ", hexd(t, 48))

md = Cs(CS_ARCH_X86, CS_MODE_64)
def dis(rva, n=96, label=""):
    print("\n--- %s @ %#x (owner %s) ---" % (label, rva, owner(rva)))
    code = b[off(rva):off(rva)+n]
    for ins in md.disasm(code, rva):
        print("  %08x  %-24s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

dis(0x7D5F20, 128, "sig-match")
dis(0x9E4020, 64, "ExGetFirmwareEnvironmentVariable")
for ssn, lab in ENT.items():
    if ssn in (0x16E, 0x1BC, 0x16D):
        ent = struct.unpack_from("<i", b, off(tbl) + 4 * ssn)[0]
        t = (tbl + (ent >> 4)) & 0xFFFFFFFFFFFFFFFF
        dis(t, 96, lab)
