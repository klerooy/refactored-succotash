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
    secs.append((nm, va, vs, rp, rs))
def off(rva):
    for nm, va, vs, rp, rs in secs:
        if va <= rva < va + max(vs, rs):
            return rp + (rva - va)
    raise KeyError(hex(rva))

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

md = Cs(CS_ARCH_X86, CS_MODE_64)
def dis(rva, n=112, label=""):
    print("\n--- %s @ %#x owner=%s ---" % (label, rva, owner(rva)))
    code = b[off(rva):off(rva)+n]
    for ins in md.disasm(code, rva):
        extra = ""
        if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
            t = int(ins.op_str, 16)
            ow = owner(t)
            extra = "  -> %s+%#x" % (ow[0], t - ow[1]) if ow else ""
        print("  %08x  %-22s %-8s %-28s%s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, extra))

dis(0x7D5F20, 160, "sig-match")
dis(0x9E4020, 128, "ExGetFirmwareEnvironmentVariable")
dis(0x9E4439, 96, "caller inside 0x9E4xxx")
