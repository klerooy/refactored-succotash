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

ENT = {0x36: "NtQuerySystemInformation", 0x16E: "NtQuerySystemEnvironmentValueEx",
       0x1BC: "NtSetSystemEnvironmentValueEx"}
# find all functions containing `cmp dword ptr [rip+...], 2`
print("=== enabled-check functions (firmware) ===")
md = Cs(CS_ARCH_X86, CS_MODE_64)
for nm, va, vs, rp, rs in secs:
    d = b[rp:rp+rs]
    for i in range(len(d) - 16):
        # 83 3D disp32 02
        if d[i] == 0x83 and d[i+1] == 0x3D and d[i+6] == 0x02:
            rva = va + i
            # find nearest preceding int3 padding that starts a function
            start = rva
            while start > va and not (b[off(start)-1] in (0xCC, 0xC3)):
                start -= 1
            # walk back <= 0x60
            s = max(va, rva - 0x40)
            # find start by looking for prologue bytes
            print("cmp@%#x owner=%s" % (rva, owner(rva)))

for t, lab in ((0x9E447C, "query-worker"), (0x7D7A58, "set-worker"),
               (0x9E40AC, "open-wrapper"), (0x7D5F20, "ExSetFirmwareEnvironmentVariable")):
    print("\nrefs to %s %#x:" % (lab, t))
    for nm, r, k in refs(t):
        print("   %s %#x %s owner=%s" % (nm, r, k, owner(r)))

# disassemble the function right after the int3 padding following ExSet
print("\n=== region after ExSet ===")
md = Cs(CS_ARCH_X86, CS_MODE_64)
def dis(rva, n, label):
    print("\n--- %s @ %#x owner=%s ---" % (label, rva, owner(rva)))
    for ins in md.disasm(b[off(rva):off(rva)+n], rva):
        extra = ""
        if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
            t = int(ins.op_str, 16)
            ow = owner(t)
            extra = "  -> %s+%#x" % (ow[0], t - ow[1]) if ow else ""
        print("  %08x  %-22s %-8s %-30s%s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, extra))
dis(0x7D5FB4, 80, "after-ExSet")
