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

for nm, a in (("ZwQuerySystemEnvironmentValueEx", 0x6BA270),
              ("ZwSetSystemEnvironmentValueEx", 0x6BAC30),
              ("ZwQuerySystemInformation", None)):
    if a is None:
        continue
    print("\n=== %s %08X ===" % (nm, a))
    o = r2o(a)
    for row in range(0, 0x40, 16):
        print("  %08X  %s" % (a + row, " ".join("%02X" % b for b in img[o+row:o+row+16])))
    # decode lea rax,[rip+disp] occurrences
    for i in range(0x40 - 7):
        if img[o+i] == 0x48 and img[o+i+1] == 0x8D and img[o+i+2] in (0x05, 0x0D, 0x15):
            disp = struct.unpack_from("<i", img, o + i + 3)[0]
            tgt = a + i + 7 + disp
            print("  lea reg%d riprel at +%02X -> %08X (%s)" % (img[o+i+2] & 7, i, tgt, sec_of(tgt)))
            if sec_of(tgt) == ".text" and tgt > 0x10000:
                pass
