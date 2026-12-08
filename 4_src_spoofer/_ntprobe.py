import struct, sys

path = r"C:\Windows\System32\ntoskrnl.exe"
img = open(path, "rb").read()
print("image", len(img), "bytes")

e_lfanew = struct.unpack_from("<I", img, 0x3C)[0]
nsec = struct.unpack_from("<H", img, e_lfanew + 6)[0]
opt_size = struct.unpack_from("<H", img, e_lfanew + 0x14)[0]
opt = e_lfanew + 0x18
magic = struct.unpack_from("<H", img, opt)[0]
ddoff = opt + (0x70 if magic == 0x20B else 0x60)
sec_off = opt + opt_size

secs = []
for i in range(nsec):
    o = sec_off + i * 0x28
    name = img[o:o+8].rstrip(b"\0").decode("latin1")
    vsize, va, rawsize, raw = struct.unpack_from("<IIII", img, o + 8)
    ch = struct.unpack_from("<I", img, o + 0x24)[0]
    secs.append((name, va, vsize, raw, rawsize, ch))
    print("  %-8s va=%08X vsize=%08X raw=%08X rawsize=%08X ch=%08X" % (name, va, vsize, raw, rawsize, ch))

def rva_to_off(rva):
    for name, va, vsize, raw, rawsize, ch in secs:
        if va <= rva < va + vsize:
            d = rva - va
            if d < rawsize:
                return raw + d
    return None

def sec_of(rva):
    for name, va, vsize, raw, rawsize, ch in secs:
        if va <= rva < va + vsize:
            return name
    return "?"

exp_rva = struct.unpack_from("<I", img, ddoff)[0]
exp = rva_to_off(exp_rva)
assert exp is not None, "no export dir"

def rva_at(off):
    return struct.unpack_from("<I", img, off)[0]

nnames = rva_at(exp + 0x18)
names_rva = rva_at(exp + 0x20)
ords_rva = rva_at(exp + 0x24)
funcs_rva = rva_at(exp + 0x1C)
print("exports: nnames=%d" % nnames)

def export_rva(want):
    for i in range(nnames):
        noff = rva_to_off(names_rva + i * 4)
        if noff is None:
            continue
        name_rva = rva_at(noff)
        name_off = rva_to_off(name_rva)
        if name_off is None:
            continue
        end = img.index(b"\0", name_off)
        nm = img[name_off:end].decode("latin1")
        if nm != want:
            continue
        ordv = struct.unpack_from("<H", img, rva_to_off(ords_rva + i * 2))[0]
        foff = rva_to_off(funcs_rva + ordv * 4)
        return rva_at(foff)
    return None

def find_ssn(rva):
    off = rva_to_off(rva)
    for i in range(3, 40):
        if img[off + i] == 0xB8:
            return struct.unpack_from("<I", img, off + i + 1)[0]
    return None

targets = ["ZwQuerySystemEnvironmentValueEx", "ZwQuerySystemInformation",
           "ZwQuerySystemTime", "ZwQueryValueKey", "ZwDeviceIoControlFile"]
ssn = {}
for t in targets:
    r = export_rva(t)
    if r is None:
        print(t, "not exported")
        continue
    s = find_ssn(r)
    ssn[t] = s
    off = rva_to_off(r)
    print("\n%s rva=%08X ssn=%s (0x%X) sec=%s" % (t, r, s, s or 0, sec_of(r)))
    print("  stub:", " ".join("%02X" % b for b in img[off:off+32]))

# locate KiServiceTable descriptor {base(u64), count(u32), limit(u32)?}
def decodes(tbl, lim):
    toff = rva_to_off(tbl)
    if toff is None:
        return False
    good = 0
    n = min(lim, 64)
    for i in range(n):
        ent = struct.unpack_from("<I", img, toff + i * 4)[0]
        rel = ent >> 4
        if ent & 0x80000000:
            rel -= 1 << 28
        fn = tbl + rel
        if sec_of(fn) == ".text":
            good += 1
    return good >= n - 2

cands = []
for name, va, vsize, raw, rawsize, ch in secs:
    if not (ch & 0x80000000):
        continue
    step = 8
    for o in range(0, vsize - 0x20, step):
        rva = va + o
        off = rva_to_off(rva)
        if off is None:
            continue
        base = struct.unpack_from("<Q", img, off)[0]
        cnt = struct.unpack_from("<I", img, off + 8)[0]
        lim = struct.unpack_from("<I", img, off + 0x10)[0]
        if not (0x1000 <= base < len(img)):
            continue
        if sec_of(base) not in (".rdata", ".text"):
            continue
        if not (0x100 <= lim <= 0x1000):
            continue
        if not decodes(base, lim):
            continue
        cands.append((rva, base, lim, cnt, name))
print("\nKiServiceTable candidates:", len(cands))
for c in cands[:8]:
    print("  desc=%08X base=%08X limit=%d count=%d in %s" % c)

if not cands:
    sys.exit(0)

rva, tbl, lim, cnt, _ = cands[0]
toff = rva_to_off(tbl)
print("\nusing desc=%08X base=%08X limit=%d" % (rva, tbl, lim))
for t in targets:
    s = ssn.get(t)
    if s is None or s >= lim:
        continue
    ent = struct.unpack_from("<I", img, toff + s * 4)[0]
    rel = ent >> 4
    if ent & 0x80000000:
        rel -= 1 << 28
    fn = tbl + rel
    off = rva_to_off(fn)
    print("\n%s impl rva=%08X sec=%s ent=%08X" % (t, fn, sec_of(fn), ent))
    if off is not None:
        print("  body:", " ".join("%02X" % b for b in img[off:off+40]))
