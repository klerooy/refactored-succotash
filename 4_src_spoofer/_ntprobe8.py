import struct

path = r"C:\Windows\System32\ntoskrnl.exe"
img = open(path, "rb").read()
e = struct.unpack_from("<I", img, 0x3C)[0]
nsec = struct.unpack_from("<H", img, e + 6)[0]
optsz = struct.unpack_from("<H", img, e + 0x14)[0]
opt = e + 0x18
magic = struct.unpack_from("<H", img, opt)[0]
ddoff = opt + (0x70 if magic == 0x20B else 0x60)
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

exp = r2o(struct.unpack_from("<I", img, ddoff)[0])
n = struct.unpack_from("<I", img, exp + 0x18)[0]
names_rva = struct.unpack_from("<I", img, exp + 0x20)[0]
ords_rva = struct.unpack_from("<I", img, exp + 0x24)[0]
funcs_rva = struct.unpack_from("<I", img, exp + 0x1C)[0]
names = []
for i in range(n):
    no = r2o(names_rva + i * 4)
    nr = struct.unpack_from("<I", img, no)[0]
    o = r2o(nr)
    end = img.index(b"\0", o)
    names.append(img[o:end].decode("latin1"))
print("total exports:", len(names))
for pat in ("Service", "Firmware", "Environment", "Acpi", "Hal"):
    hits = [x for x in names if pat.lower() in x.lower()]
    print("\n-- %s (%d) --" % (pat, len(hits)))
    for h in hits[:60]:
        print("   ", h)
