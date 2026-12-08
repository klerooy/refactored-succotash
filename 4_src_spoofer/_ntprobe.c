/* ntprobe.c - offline inspection of ntoskrnl.exe.
 *
 * Finds the exported Zw stubs, reads the syscall number out of each stub, walks
 * the file's KiServiceTable descriptor to decode the real Nt implementation,
 * and dumps the first bytes of each implementation.  Used to choose the inline
 * detour prologue for the EFI (G5) and system-information (G7) hooks.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

static u8*  g_img;
static u32  g_len;

typedef struct { char name[9]; u32 va, vsize, raw, rawsize, ch; } SEC;
static SEC g_sec[32];
static u32 g_nsec;

static u32 rva_to_off(u32 rva) {
    u32 i;
    for (i = 0; i < g_nsec; ++i) {
        if (rva >= g_sec[i].va && rva < g_sec[i].va + g_sec[i].vsize) {
            u32 d = rva - g_sec[i].va;
            if (d < g_sec[i].rawsize) return g_sec[i].raw + d;
        }
    }
    return 0;
}
static const char* sec_of(u32 rva) {
    u32 i;
    for (i = 0; i < g_nsec; ++i)
        if (rva >= g_sec[i].va && rva < g_sec[i].va + g_sec[i].vsize)
            return g_sec[i].name;
    return "?";
}
static int in_sec(const char* name, u32 rva) {
    return strcmp(sec_of(rva), name) == 0;
}

static u32 export_rva(const char* want) {
    u32 lfanew = *(u32*)(g_img + 0x3C);
    u32 opt = lfanew + 0x18;
    u32 magic = *(u16*)(g_img + opt);
    u32 ddoff = opt + (magic == 0x20B ? 0x70 : 0x60);
    u32 exp_rva = *(u32*)(g_img + ddoff);
    u32 exp_off, nnames, names_rva, ords_rva, funcs_rva, i;
    if (!exp_rva) return 0;
    exp_off = rva_to_off(exp_rva);
    if (!exp_off) return 0;
    nnames    = *(u32*)(g_img + exp_off + 0x18);
    names_rva = *(u32*)(g_img + exp_off + 0x20);
    ords_rva  = *(u32*)(g_img + exp_off + 0x24);
    funcs_rva = *(u32*)(g_img + exp_off + 0x1C);
    for (i = 0; i < nnames; ++i) {
        u32 noff = rva_to_off(names_rva + i * 4);
        u32 ord, foff;
        const char* nm = (const char*)(g_img + *(u32*)(g_img + noff));
        if (strcmp(nm, want) != 0) continue;
        ord  = *(u16*)(g_img + rva_to_off(ords_rva + i * 2));
        foff = rva_to_off(funcs_rva + ord * 4);
        return *(u32*)(g_img + foff);
    }
    return 0;
}

static void dump(const char* tag, u32 rva, u32 n) {
    u32 off = rva_to_off(rva), i;
    printf("%-32s rva=%08X sec=%-8s ", tag, rva, sec_of(rva));
    for (i = 0; i < n && off + i < g_len; ++i) printf("%02X ", g_img[off + i]);
    printf("\n");
}

static int ssn_of(u32 rva) {
    u32 off = rva_to_off(rva), i;
    for (i = 3; i < 32; ++i)
        if (g_img[off + i] == 0xB8) return *(u32*)(g_img + off + i + 1);
    return -1;
}

static int decodes_ok(u32 tbl_rva, u32 lim) {
    u32 toff = rva_to_off(tbl_rva), i, good = 0;
    if (!toff) return 0;
    for (i = 0; i < lim && i < 64; i += 1) {
        u32 ent = *(u32*)(g_img + toff + i * 4);
        long rel = (long)ent >> 4;
        u32 fn = (u32)((long)tbl_rva + rel);
        if (in_sec(".text", fn)) ++good;
    }
    return good >= (lim < 64 ? lim : 64) - 2;
}

int main(void) {
    FILE* f = fopen("C:\\Windows\\System32\\ntoskrnl.exe", "rb");
    u32 i, lfanew, opt, nsec_off, lim = 0, tbl = 0, tbl_off;
    const char* names[] = { "ZwQuerySystemInformation",
                            "ZwQuerySystemEnvironmentValueEx" };
    int ssn[2];

    if (!f) { printf("open failed\n"); return 1; }
    fseek(f, 0, SEEK_END); g_len = (u32)ftell(f); fseek(f, 0, SEEK_SET);
    g_img = (u8*)malloc(g_len);
    if (fread(g_img, 1, g_len, f) != g_len) { printf("read failed\n"); return 1; }
    fclose(f);

    lfanew = *(u32*)(g_img + 0x3C);
    opt = lfanew + 0x18;
    g_nsec = *(u16*)(g_img + lfanew + 0x06);
    nsec_off = lfanew + 0x18 + *(u16*)(g_img + lfanew + 0x14);
    for (i = 0; i < g_nsec && i < 32; ++i) {
        SEC* s = &g_sec[i];
        memcpy(s->name, g_img + nsec_off + i * 0x28, 8);
        s->name[8] = 0;
        s->vsize   = *(u32*)(g_img + nsec_off + i * 0x28 + 0x08);
        s->va      = *(u32*)(g_img + nsec_off + i * 0x28 + 0x0C);
        s->rawsize = *(u32*)(g_img + nsec_off + i * 0x28 + 0x10);
        s->raw     = *(u32*)(g_img + nsec_off + i * 0x28 + 0x14);
        s->ch      = *(u32*)(g_img + nsec_off + i * 0x28 + 0x24);
    }
    printf("image %u bytes, %u sections\n", g_len, g_nsec);
    for (i = 0; i < g_nsec; ++i)
        printf("  %-8s va=%08X vsize=%08X raw=%08X ch=%08X\n",
               g_sec[i].name, g_sec[i].va, g_sec[i].vsize,
               g_sec[i].raw, g_sec[i].ch);

    for (i = 0; i < 2; ++i) {
        u32 rva = export_rva(names[i]);
        ssn[i] = rva ? ssn_of(rva) : -1;
        printf("\n%s: rva=%08X ssn=%d (0x%X)\n", names[i], rva, ssn[i], ssn[i]);
        if (rva) dump("  stub", rva, 24);
    }

    /* Locate KiServiceTable: the descriptor is {Base, Count, Limit, Number}
     * inside a writable section; Base points at a u32 array in .rdata whose
     * entries decode into .text. */
    for (i = 0; i < g_nsec; ++i) {
        SEC* s = &g_sec[i];
        u32 o;
        if (!(s->ch & 0x80000000u)) continue;
        for (o = 0; o + 0x20 <= s->vsize; o += 8) {
            u32 rva = s->va + o, off = rva_to_off(rva);
            u64 base; u32 l;
            if (!off) continue;
            base = *(u64*)(g_img + off);
            l = *(u32*)(g_img + off + 0x10);
            if (base < 0x1000 || base > g_len) continue;
            if (!in_sec(".rdata", (u32)base) && !in_sec(".text", (u32)base))
                continue;
            if (l < 0x100 || l > 0x1000) continue;
            if (!decodes_ok((u32)base, l)) continue;
            tbl = (u32)base; lim = l;
            printf("\nKiServiceTable: desc=%08X base=%08X limit=%u\n",
                   rva, tbl, lim);
            break;
        }
        if (tbl) break;
    }
    if (!tbl) { printf("\nKiServiceTable not located\n"); return 0; }

    tbl_off = rva_to_off(tbl);
    for (i = 0; i < 2; ++i) {
        u32 ent, fn;
        long rel;
        if (ssn[i] < 0 || (u32)ssn[i] >= lim) continue;
        ent = *(u32*)(g_img + tbl_off + ssn[i] * 4);
        rel = (long)ent >> 4;
        fn = (u32)((long)tbl + rel);
        printf("\n%s implementation: entry=%08X rel=%ld rva=%08X sec=%s\n",
               names[i], ent, rel, fn, sec_of(fn));
        dump("  body", fn, 32);
    }
    return 0;
}
