import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = r"C:\Windows\System32\ntoskrnl.exe"
b = open(P, "rb").read()
e = struct.unpack_from("<I", b, 0x3C)[0]
coff = e + 4
nsec = struct.unpack_from("<H", b, coff + 2)[0]
opt = coff + 20
st = opt + struct.unpack_from("<H", b, coff + 16)[0]
secs = []
for i in range(nsec):
    o = st + 40 * i
    nm = b[o:o+8].rstrip(b"\0").decode()
    vs, va, rs, rp = struct.unpack_from("<IIII", b, o + 8)
    secs.append((nm, va, vs, rp, rs))
def off(rva):
    for nm, va, vs, rp, rs in secs:
        if va <= rva < va + max(vs, rs):
            return rp + (rva - va)
    raise KeyError(hex(rva))
def secname(rva):
    for nm, va, vs, rp, rs in secs:
        if va <= rva < va + max(vs, rs):
            return nm
    return "?"

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False
print("=== dispatcher @0x6cef80 (sec %s) ===" % secname(0x6CEF80))
for ins in md.disasm(b[off(0x6CEF80):off(0x6CEF80)+180], 0x6CEF80):
    print("  %08x  %-22s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

# look for RIP-relative lea/mov in a wider window and resolve targets
print("\n=== rip-relative refs in 0x6ce000..0x6cf400 ===")
start, end = 0x6CE000, 0x6CF400
code = b[off(start):off(end)]
for ins in md.disasm(code, start):
    if "rip + " in ins.op_str or "rip - " in ins.op_str:
        # capstone prints 'qword ptr [rip + 0x...]'
        import re
        m = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)\]", ins.op_str)
        if not m:
            m = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)", ins.op_str)
        if m:
            d = int(m.group(2), 16)
            if m.group(1) == "-":
                d = -d
            t = ins.address + ins.size + d
            if 0x200000 <= t < 0xC00000:
                print("  %08x  %-8s %-34s -> %#x %s" % (ins.address, ins.mnemonic, ins.op_str, t, secname(t)))
