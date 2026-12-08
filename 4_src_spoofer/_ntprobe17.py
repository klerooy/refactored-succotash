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
    secs.append((nm, va, vs, ra, rs))

def r2o(rva):
    for nm, va, vs, ra, rs in secs:
        if va <= rva < va + vs and rva - va < rs:
            return ra + (rva - va)
    return None

def sec_of(rva):
    for nm, va, vs, ra, rs in secs:
        if va <= rva < va + vs:
            return nm
    return "?"

def dump(name, start, ln):
    print("\n=== %s %08X (%s) ===" % (name, start, sec_of(start)))
    o = r2o(start)
    for row in range(0, ln, 16):
        print("  %08X  %s" % (start + row, " ".join("%02X" % b for b in img[o+row:o+row+16])))
    for i in range(0, ln - 5):
        if img[o+i] in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", img, o+i+1)[0]
            tgt = start + i + 5 + rel
            print("  %s +%02X -> %08X (%s) %s" % (
                "call" if img[o+i] == 0xE8 else "jmp", i, tgt, sec_of(tgt),
                " ".join("%02X" % x for x in img[r2o(tgt):r2o(tgt)+12]) if r2o(tgt) else ""))

dump("ExGetFirmwareEnvironmentVariable", 0x9E4020, 0x86)
dump("candidate Nt impl", 0x7D5F20, 0x8C)
dump("callee 7D7A55", 0x7D7A55, 0x90)
