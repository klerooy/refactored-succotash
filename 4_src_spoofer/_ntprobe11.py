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

for target in (0x9E40AC, 0x9E4020):
    print("\n=== callers of %08X (%s) ===" % (target, sec_of(target)))
    o = r2o(target)
    print("  body:", " ".join("%02X" % b for b in img[o:o+32]))
    for nm, va, vs, ra, rs in secs:
        if nm not in (".text", "PAGE"):
            continue
        n = min(vs, rs)
        for i in range(0, n - 5):
            if img[ra+i] != 0xE8:
                continue
            rel = struct.unpack_from("<i", img, ra+i+1)[0]
            crva = va + i
            if crva + 5 + rel != target:
                continue
            print("  call at %08X (%s)" % (crva, nm))
