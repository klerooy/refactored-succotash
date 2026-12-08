import struct, sys, os, glob

def u16(d,o): return struct.unpack_from('<H', d, o)[0]
def u32(d,o): return struct.unpack_from('<I', d, o)[0]
def u64(d,o): return struct.unpack_from('<Q', d, o)[0]

MODSIZE = 0x128  # SYSTEM_MODULE_ENTRY: 4*8 + 4 + 4 + 4*2 + 256 = 0x128? 32+8+8+256=304=0x130

def parse(path):
    d = open(path,'rb').read()
    print('='*100)
    print(os.path.basename(path), 'size', len(d))
    print('sig', d[0:8])
    print('ver', u32(d,8), u32(d,0xc))
    print('dtb', hex(u64(d,0x10)), 'pfn', hex(u64(d,0x18)),
          'ldr', hex(u64(d,0x20)), 'proc', hex(u64(d,0x28)))
    print('machine', u32(d,0x30), 'cpus', u32(d,0x34))
    bc = u32(d,0x38)
    p = [u64(d,0x40+8*i) for i in range(4)]
    print('bugcheck 0x%X' % bc, [hex(x) for x in p])
    print('kdd', hex(u64(d,0x60)), 'numruns?', u32(d,0x80))
    # triage header at 0x2000
    t = {}
    names = ['ServicePackBuild','SizeOfDump','ValidOffset','ContextOffset',
             'ExceptionOffset','MmOffset','UnloadedDriversOffset','PrcbOffset',
             'ProcessOffset','ThreadOffset','CallStackOffset','SizeOfCallStack',
             'DriverListOffset','DriverCount','StringPoolOffset','StringPoolSize',
             'BrokenDriverOffset','BrokenDriverSize','TriageOptions','TopOfStack',
             'DataPageAddress','DataPageOffset','DataPageSize','DebuggerDataOffset',
             'DebuggerDataSize','DataBlocksOffset','DataBlocksCount','MaxBlocks']
    for i,n in enumerate(names[:18]):
        t[n] = u32(d, 0x2000 + i*4)
    print('triage:', {k:v for k,v in t.items()})
    # context
    co = t['ContextOffset']
    if 0 < co < len(d)-0x200:
        ctx = d[co:co+0x4d0]
        flags = u32(ctx,0x30)
        rip = u64(ctx,0xf8); rsp = u64(ctx,0x98)
        print('context at %x flags %x rip %x rsp %x rbp %x' % (co,flags,rip,rsp,u64(ctx,0xa0)))
        print('  rax %x rbx %x rcx %x rdx %x rsi %x rdi %x' % (
            u64(ctx,0x78),u64(ctx,0x90),u64(ctx,0x80),u64(ctx,0x88),u64(ctx,0xa8),u64(ctx,0xb0)))
        print('  r8 %x r9 %x r10 %x r11 %x r12 %x r13 %x r14 %x r15 %x' % tuple(
            u64(ctx,0xb8+8*i) for i in range(8)))
    # exception
    eo = t['ExceptionOffset']
    if 0 < eo < len(d)-0x100:
        print('except at %x code %x addr %x npar %d' % (eo,u32(d,eo),u64(d,eo+0x10),u32(d,eo+0x18)))
    # driver list
    do = t['DriverListOffset']; dc = t['DriverCount']
    mods = []
    for i in range(min(dc, 400)):
        o = do + i*MODSIZE
        if o + MODSIZE > len(d): break
        base = u64(d,o+0x10); size = u32(d,o+0x18); name = d[o+0x28:o+0x28+256].split(b'\0')[0].decode('latin1')
        mods.append((base,size,name))
    print('drivers', len(mods))
    for b,s,n in mods[:5]: print('   %016x %8x %s' % (b,s,n))
    # callstack
    cso = t['CallStackOffset']; css = t['SizeOfCallStack']
    print('callstack off %x size %x' % (cso, css))
    if 0 < cso < len(d) and css and cso+css <= len(d):
        stack = d[cso:cso+css]
        # print qwords resolving to modules
        def resolve(v):
            for b,s,n in mods:
                if b <= v < b+s:
                    return '%s+0x%x' % (n, v-b)
            return None
        if ctx and rsp:
            # find stack bytes at rsp by searching dump for a phys->file mapping is hard;
            # just scan the callstack area sequentially
            pass
        print('stack qwords (module-resolved):')
        cnt=0
        for i in range(0, min(len(stack), 0x600), 8):
            v = struct.unpack_from('<Q', stack, i)[0]
            r = resolve(v)
            if r:
                print('   [%04x] %016x %s' % (cso+i, v, r))
                cnt+=1
                if cnt>60: break
    # unloaded drivers
    uo = t['UnloadedDriversOffset']
    print('unloaded off', hex(uo))
    # strings of interest in the whole dump
    for pat in [b'spoof_drv', b'RRSpoof', b'~0ad', b'_play']:
        idx = d.find(pat)
        print('find', pat, hex(idx) if idx>=0 else -1)

for p in sorted(glob.glob(sys.argv[1] if len(sys.argv)>1 else 'crashdiag/*.dmp')):
    try:
        parse(p)
    except Exception as e:
        print('ERR', p, e)
