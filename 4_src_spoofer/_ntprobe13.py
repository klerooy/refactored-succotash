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

def dump_calls(name, start, ln=0x100):
    print("\n=== %s %08X (%s) ===" % (name, start, sec_of(start)))
    o = r2o(start)
    for i in range(0, ln - 5):
        b = img[o+i]
        if b in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", img, o+i+1)[0]
            tgt = start + i + 5 + rel
            nm = sec_of(tgt)
            extra = ""
            if nm == ".text":
                extra = " " + " ".join("%02X" % x for x in img[r2o(tgt):r2o(tgt)+8])
            print("  %s +%02X -> %08X (%s)%s" % ("call" if b == 0xE8 else "jmp", i, tgt, nm, extra))

dump_calls("acpi worker 0xA3DC0C", 0xA3DC0C, 0x140)
# find callers of HalpAcpiGetTable body and HalAcpiGetTableEx
for t in (0x4871A8, 0x487190, 0xA3DC0C):
    print("\ncallers of %08X:" % t)
    cnt = 0
    for nm, va, vs, ra, rs in secs:
        if nm not in (".text", "PAGE", "POOLCODE"):
            continue
        n = min(vs, rs)
        for i in range(0, n - 5):
            if img[ra+i] != 0xE8:
                continue
            rel = struct.unpack_from("<i", img, ra+i+1)[0]
            crva = va + i
            if crva + 5 + rel == t:
                print("  %08X (%s)" % (crva, nm))
                cnt += 1
                if cnt > 20:
                    break
