import struct

P = r"C:\Windows\System32\ntoskrnl.exe"
b = open(P, "rb").read()

e = struct.unpack_from("<I", b, 0x3C)[0]
coff = e + 4
nsec = struct.unpack_from("<H", b, coff + 2)[0]
opt = coff + 20
sec_tab = opt + struct.unpack_from("<H", b, coff + 16)[0]
secs = []
for i in range(nsec):
    o = sec_tab + 40 * i
    name = b[o:o+8].rstrip(b"\0").decode()
    vsize, va, rsize, rptr = struct.unpack_from("<IIII", b, o + 8)
    secs.append((name, va, vsize, rptr, rsize))

def off(rva):
    for name, va, vs, rp, rs in secs:
        if va <= rva < va + max(vs, rs):
            return rp + (rva - va)
    raise KeyError(hex(rva))

def hexd(rva, n=48):
    o = off(rva)
    d = b[o:o+n]
    return " ".join("%02x" % x for x in d)

print("ZwQuerySystemEnvironmentValueEx @6ba270:", hexd(0x6BA270, 64))
print("ZwSetSystemEnvironmentValueEx  @6bac30:", hexd(0x6BAC30, 64))
print("ZwQuerySystemInformation      @6b7b70:", hexd(0x6B7B70, 64))
print("NtQuerySystemInformation      @a57160:", hexd(0xA57160, 48))
print("ExGetSystemFirmwareTable      @7ce9d0:", hexd(0x7CE9D0, 48))
print("ExGetFirmwareEnvironmentVar   @9e4020:", hexd(0x9E4020, 48))

# corrected signature: 36 bytes, wildcard only the disp32 of `cmp dword [rip+d],2`
pat = bytes.fromhex(
    "48895C240848896C24104889742418"
    "57" "4883EC30" "833D" "AABBCCDD" "02"
    "418BF1" "498BD8" "488BEA")
wild = set(range(21, 25))  # 0-based offsets of the disp32

def scan(seg_va, seg):
    out = []
    n = len(pat)
    for i in range(0, len(seg) - n):
        ok = True
        for j in range(n):
            if j in wild:
                continue
            if seg[i + j] != pat[j]:
                ok = False
                break
        if ok:
            out.append(seg_va + i)
    return out

hits = []
for name, va, vs, rp, rs in secs:
    if "INIT" in name or name == ".data":
        continue
    hits += scan(va, b[rp:rp+rs])
print("sig hits:", [hex(x) for x in hits])
for h in hits:
    print("  @%x:" % h, hexd(h, 64))

def refs_to(target, call_only=True):
    out = []
    for name, va, vs, rp, rs in secs:
        seg = b[rp:rp+rs]
        for i in range(len(seg) - 5):
            if seg[i] == 0xE8:
                rel = struct.unpack_from("<i", seg, i + 1)[0]
                if va + i + 5 + rel == target:
                    out.append((name, va + i))
            elif not call_only and seg[i] == 0xE9:
                rel = struct.unpack_from("<i", seg, i + 1)[0]
                if va + i + 5 + rel == target:
                    out.append((name, va + i))
    return out

for h in hits:
    print("callers of %x:" % h, [(n, hex(x)) for n, x in refs_to(h)])
