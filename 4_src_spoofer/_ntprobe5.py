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
    ch = struct.unpack_from("<I", img, o + 0x24)[0]
    secs.append((nm, va, vs, ra, rs, ch))

def r2o(rva):
    for nm, va, vs, ra, rs, ch in secs:
        if va <= rva < va + vs and rva - va < rs:
            return ra + (rva - va)
    return None

def sec_of(rva):
    for nm, va, vs, ra, rs, ch in secs:
        if va <= rva < va + vs:
            return nm
    return "?"

start = 0x6CEF80
off = r2o(start)
print("bytes at %08X (%s):" % (start, sec_of(start)))
for row in range(0, 0x180, 16):
    chunk = img[off+row:off+row+16]
    print("%08X  %s" % (start+row, " ".join("%02X" % b for b in chunk)))

# scan for rip-relative references in this window (REX + opcode with modrm rm=101)
print("\nrip-relative candidates:")
for i in range(0, 0x180 - 8):
    b = img[off+i]
    if b not in (0x8B, 0x89, 0x8D, 0x3B, 0x39, 0x48, 0x4C):
        continue
    # look for pattern: [REX] opcode 05/0D/15/1D/25/2D/35/3D (modrm mod=00 rm=101) disp32
    j = i
    rex = 0
    if img[off+j] in (0x48, 0x4C, 0x49, 0x44):
        rex = img[off+j]
        j += 1
    if j >= 0x180:
        continue
    op = img[off+j]
    if op in (0x8B, 0x89, 0x8D, 0x3B, 0x39, 0x03, 0x01):
        modrm_off = j + 1
        if modrm_off < 0x180:
            m = img[off+modrm_off]
            if (m & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", img, off+modrm_off+1)[0]
                tgt = start + modrm_off + 5 + disp
                print("  +%03X rex=%02X op=%02X modrm=%02X raw disp=%d -> %08X (%s)" %
                      (i, rex, op, m, disp, tgt, sec_of(tgt)))
