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

# export directory
dd = opt + 0x70
erva, esz = struct.unpack_from("<II", img, dd)
eo = r2o(erva)
nnames, naddrs, nords = struct.unpack_from("<III", img, eo + 0x18)
no = r2o(struct.unpack_from("<I", img, eo + 0x20)[0])
ao = r2o(struct.unpack_from("<I", img, eo + 0x1C)[0])
oo = r2o(struct.unpack_from("<I", img, eo + 0x24)[0])

want = {}
targets = ("ExGetSystemFirmwareTable", "ExGetFirmwareEnvironmentVariable",
           "HalGetEnvironmentVariableEx", "HalGetEnvironmentVariable",
           "ZwQuerySystemEnvironmentValueEx", "ZwSetSystemEnvironmentValueEx",
           "NtQuerySystemEnvironmentValueEx", "NtSetSystemEnvironmentValueEx",
           "ExAcquireRundownProtection", "IoGetDeviceObjectPointer")
for i in range(nnames):
    nr = struct.unpack_from("<I", img, no + i * 4)[0]
    nm = img[r2o(nr):img.index(b"\0", r2o(nr))].decode("latin1")
    if nm in targets:
        oi = struct.unpack_from("<H", img, oo + i * 2)[0]
        frva = struct.unpack_from("<I", img, ao + oi * 4)[0]
        want[nm] = frva
for k in targets:
    v = want.get(k)
    if v is None:
        print("%-34s not exported" % k)
    else:
        o = r2o(v)
        print("%-34s %08X  %s" % (k, v, " ".join("%02X" % b for b in img[o:o+16])))
