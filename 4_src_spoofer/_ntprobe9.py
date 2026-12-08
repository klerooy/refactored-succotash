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

def sec_of(rva):
    for nm, va, vs, ra, rs in secs:
        if va <= rva < va + vs:
            return nm
    return "?"

exp = r2o(struct.unpack_from("<I", img, ddoff)[0])
n = struct.unpack_from("<I", img, exp + 0x18)[0]
names_rva = struct.unpack_from("<I", img, exp + 0x20)[0]
ords_rva = struct.unpack_from("<I", img, exp + 0x24)[0]
funcs_rva = struct.unpack_from("<I", img, exp + 0x1C)[0]

def exp_rva(want):
    for i in range(n):
        no = r2o(names_rva + i * 4)
        nr = struct.unpack_from("<I", img, no)[0]
        o = r2o(nr)
        end = img.index(b"\0", o)
        if img[o:end].decode("latin1") == want:
            ordv = struct.unpack_from("<H", img, r2o(ords_rva + i * 2))[0]
            return struct.unpack_from("<I", img, r2o(funcs_rva + ordv * 4))[0]
    return None

targets = ["ExGetFirmwareEnvironmentVariable", "HalGetEnvironmentVariableEx",
           "HalGetEnvironmentVariable", "ExGetSystemFirmwareTable",
           "HalAcpiGetTableEx", "ExEnumerateSystemFirmwareTables",
           "HalEnumerateEnvironmentVariablesEx", "NtEnumerateSystemEnvironmentValuesEx"]
for t in targets:
    rva = exp_rva(t)
    if rva is None:
        print("%s: NOT EXPORTED" % t)
        continue
    o = r2o(rva)
    print("\n%s rva=%08X sec=%s" % (t, rva, sec_of(rva)))
    for row in range(0, 0x40, 16):
        print("  %08X  %s" % (rva + row, " ".join("%02X" % b for b in img[o+row:o+row+16])))
    # decode calls in first 0x40 bytes
    for i in range(0, 0x3C):
        if img[o+i] == 0xE8:
            rel = struct.unpack_from("<i", img, o+i+1)[0]
            tgt = rva + i + 5 + rel
            print("    call at +%02X -> %08X (%s)" % (i, tgt, sec_of(tgt)))
        if img[o+i] == 0xE9:
            rel = struct.unpack_from("<i", img, o+i+1)[0]
            tgt = rva + i + 5 + rel
            print("    jmp  at +%02X -> %08X (%s)" % (i, tgt, sec_of(tgt)))
