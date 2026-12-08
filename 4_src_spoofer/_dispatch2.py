import struct, re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P = r"C:\Windows\System32\ntoskrnl.exe"
b = open(P, "rb").read()
e = struct.unpack_from("<I", b, 0x3C)[0]; coff = e + 4
nsec = struct.unpack_from("<H", b, coff + 2)[0]; opt = coff + 20
st = opt + struct.unpack_from("<H", b, coff + 16)[0]
secs = []
for i in range(nsec):
    o = st + 40 * i; nm = b[o:o+8].rstrip(b"\0").decode()
    vs, va, rs, rp = struct.unpack_from("<IIII", b, o + 8); secs.append((nm, va, vs, rp, rs))
def off(r):
    for nm, va, vs, rp, rs in secs:
        if va <= r < va + max(vs, rs): return rp + (r - va)
    raise KeyError(hex(r))
def sn(r):
    for nm, va, vs, rp, rs in secs:
        if va <= r < va + max(vs, rs): return nm
    return "?"
md = Cs(CS_ARCH_X86, CS_MODE_64)
for base, ln, lab in ((0x6CF390, 220, "KiSystemServiceRepeat"),):
    print("=== %s @%#x (%s) ===" % (lab, base, sn(base)))
    for ins in md.disasm(b[off(base):off(base)+ln], base):
        print("  %08x  %-24s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
print()
# find qword pointers in .data that land in .text around 0xA57000-0xA58000 (qsi neighborhood)
print("=== qwords in writable sections pointing near 0xA57160 ===")
for nm, va, vs, rp, rs in secs:
    d = b[rp:rp+rs]
    for i in range(0, len(d) - 8, 8):
        q = struct.unpack_from("<Q", d, i)[0]
        if abs(q - 0xA57160) < 0x2000:
            print("  %s rva %#x -> %#x" % (nm, va + i, q))
