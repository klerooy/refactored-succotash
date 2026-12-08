/* spoof_acpi.c - G7: ACPI table OEM identifiers.
 *
 * EAC reads the ACPI tables through GetSystemFirmwareTable / the firmware
 * table provider and hashes the OEM ID (header +0x0A, 6 bytes) and the OEM
 * Table ID (header +0x10, 8 bytes) of every table it knows: DSDT, APIC, WAET,
 * HPET and the IOMMU table (DMAR on Intel, IVRS on AMD).  Those strings come
 * from the board firmware and survive every registry, SMBIOS and disk vector:
 * they are part of the same board fingerprint as the SMBIOS serials.
 *
 * The host reads each table through GetSystemFirmwareTable, builds a new
 * 36-byte header with replacement OEM strings, recomputes the table-wide
 * 8-bit checksum (ACPI checksums cover the whole table, not just the header)
 * and hands both the original and the replacement header to the kernel image.
 * The kernel maps the physical table, writes the header only when it still
 * matches the original, and recomputes the checksum again.
 *
 * The change is journaled as one blob per table, so `restore` sends the
 * original header back through the same path.  Firmware is never flashed.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* ACPI table header layout (ACPI 6.x, 36 bytes):
 *   0x00 Signature[4]      0x04 Length u32       0x08 Revision u8
 *   0x09 Checksum u8       0x0A OEM ID[6]        0x10 OEM Table ID[8]
 *   0x18 OEM Revision u32  0x1C Creator ID[4]    0x20 Creator Revision u32
 */
#define ACPI_HDR_LEN   36u
#define ACPI_OFF_OEMID 0x0Au
#define ACPI_OFF_TABLE 0x10u
#define ACPI_OEMID_LEN 6u
#define ACPI_TABLE_LEN 8u

/* The board is an MSI B450M: a plausible replacement keeps the OEM ID in the
 * same family (MSI's ACPI OEM ID is "MSI_NB") but moves the table id to a
 * different MSI model, so nothing in the fingerprint still names the real
 * board while the values remain internally consistent. */
static const char g_acpi_vendor[ACPI_OEMID_LEN] = { 'M','S','I','_','N','B' };

static const char* const g_acpi_targets[] = {
    "DSDT", "APIC", "WAET", "HPET", "DMAR", "IVRS"
};
#define ACPI_TARGETS (sizeof g_acpi_targets / sizeof g_acpi_targets[0])

static unsigned acpi_a0(const unsigned char* h) {
    return (unsigned)h[0] | ((unsigned)h[1] << 8) |
           ((unsigned)h[2] << 16) | ((unsigned)h[3] << 24);
}

/* Locate the header inside a GetSystemFirmwareTable reply.  On current Windows
 * the reply starts with the raw table, but older firmware-table paths prefix a
 * 4-byte signature; accept an exact signature at 0 or 4 and let the length
 * field confirm.  1 = found, *off receives the header offset. */
static int acpi_frame(unsigned char* buf, unsigned got, const char* sig,
                      unsigned* off, unsigned* len) {
    unsigned cand[3] = { 0, 4, 8 };
    unsigned i;
    for (i = 0; i < 3; ++i) {
        unsigned o = cand[i];
        if (o + ACPI_HDR_LEN > got) continue;
        if (memcmp(buf + o, sig, 4) != 0) continue;
        {
            unsigned l = acpi_a0(buf + o + 4);
            if (l < ACPI_HDR_LEN || l > got - o) continue;
            *off = o;
            *len = l;
            return 1;
        }
    }
    return 0;
}

/* Read one table.  Returns a malloc'd copy of the table itself (header first)
 * and its length, or 0 when the table is not present on this firmware. */
static int acpi_read(const char* sig, unsigned char** out, unsigned* outlen) {
    DWORD id;
    DWORD size;
    unsigned char* buf;
    DWORD got;
    unsigned off = 0, len = 0;

    *out = NULL;
    *outlen = 0;
    memcpy(&id, sig, 4);
    size = GetSystemFirmwareTable('ACPI', id, NULL, 0);
    if (!size) return 0;
    if (size > 0x200000u) return 0;
    buf = (unsigned char*)malloc(size);
    if (!buf) return 0;
    got = GetSystemFirmwareTable('ACPI', id, buf, size);
    if (!got || !acpi_frame(buf, got, sig, &off, &len)) {
        free(buf);
        return 0;
    }
    *out = (unsigned char*)malloc(len);
    if (!*out) {
        free(buf);
        return 0;
    }
    memcpy(*out, buf + off, len);
    *outlen = len;
    free(buf);
    return 1;
}

/* Deterministic per seed: `--new-id` rotates the ACPI table id with the rest. */
static void acpi_new_table_id(char out[ACPI_TABLE_LEN]) {
    unsigned char r[4];
    static const char hex[] = "0123456789ABCDEF";
    unsigned i;
    sp_id_reset("acpi-table-id");
    sp_id_bytes(r, sizeof r);
    out[0] = 'M';
    out[1] = 'S';
    out[2] = '-';
    out[3] = '7';
    for (i = 0; i < 4; ++i) out[4 + i] = hex[r[i] & 0x0F];
}

/* Build the replacement header for one table.  The checksum is recomputed
 * over the whole table, exactly as the driver will, so the "already patched"
 * comparison in the kernel matches byte for byte. */
static void acpi_build(const unsigned char* table, unsigned len,
                       const char* table_id, unsigned char hdr[ACPI_HDR_LEN]) {
    unsigned i;
    unsigned sum = 0;
    memcpy(hdr, table, ACPI_HDR_LEN);
    memcpy(hdr + ACPI_OFF_OEMID, g_acpi_vendor, ACPI_OEMID_LEN);
    memcpy(hdr + ACPI_OFF_TABLE, table_id, ACPI_TABLE_LEN);
    /* The sum spans the table, so patch a working copy of the full table. */
    {
        unsigned char* tmp = (unsigned char*)malloc(len ? len : 1);
        if (!tmp) return;
        memcpy(tmp, table, len);
        memcpy(tmp + ACPI_OFF_OEMID, g_acpi_vendor, ACPI_OEMID_LEN);
        memcpy(tmp + ACPI_OFF_TABLE, table_id, ACPI_TABLE_LEN);
        tmp[9] = 0;
        for (i = 0; i < len; ++i) sum += tmp[i];
        hdr[9] = (unsigned char)(0u - (sum & 0xFFu));
        free(tmp);
    }
}

static int acpi_header_valid(const unsigned char* table, unsigned len) {
    unsigned i, sum = 0;
    for (i = 0; i < len; ++i) sum += table[i];
    return (sum & 0xFFu) == 0;
}

static void acpi_ids_hex(const unsigned char* hdr, char* out, size_t cap) {
    unsigned i;
    char* p = out;
    if (!out || cap < 20) return;
    for (i = 0; i < ACPI_OEMID_LEN; ++i) *p++ = (hdr[ACPI_OFF_OEMID + i] >= 32)
        ? (char)hdr[ACPI_OFF_OEMID + i] : '.';
    *p++ = '/';
    for (i = 0; i < ACPI_TABLE_LEN; ++i) *p++ = (hdr[ACPI_OFF_TABLE + i] >= 32)
        ? (char)hdr[ACPI_OFF_TABLE + i] : '.';
    *p = 0;
}

void sp_acpi_scan(void) {
    unsigned i;
    unsigned present = 0;
    for (i = 0; i < ACPI_TARGETS; ++i) {
        unsigned char* t = NULL;
        unsigned len = 0;
        char ids[24];
        if (!acpi_read(g_acpi_targets[i], &t, &len)) continue;
        acpi_ids_hex(t, ids, sizeof ids);
        sp_log(SP_LOG_INFO, "acpi: %s %s (%u bytes%s)", g_acpi_targets[i], ids,
               len, acpi_header_valid(t, len) ? "" : ", bad checksum");
        free(t);
        ++present;
    }
    if (!present)
        sp_log(SP_LOG_WARN, "acpi: firmware table provider returned no tables");
}

/* Fill ents[] with every table that exists on this machine.  Returns the
 * number of entries, 0 when nothing could be read. */
static unsigned acpi_collect(SP_ACPI_ENT* ents, unsigned cap) {
    unsigned i, n = 0;
    char table_id[ACPI_TABLE_LEN];
    acpi_new_table_id(table_id);
    for (i = 0; i < ACPI_TARGETS && n < cap; ++i) {
        unsigned char* t = NULL;
        unsigned len = 0;
        if (!acpi_read(g_acpi_targets[i], &t, &len)) continue;
        if (len < ACPI_HDR_LEN) {
            free(t);
            continue;
        }
        memset(&ents[n], 0, sizeof ents[n]);
        memcpy(ents[n].sig, g_acpi_targets[i], 4);
        ents[n].len = len;
        memcpy(ents[n].oldhdr, t, ACPI_HDR_LEN);
        acpi_build(t, len, table_id, ents[n].newhdr);
        free(t);
        ++n;
    }
    return n;
}

/* The firmware-table API does not serve the RSDP pages directly: the tables a
 * reader gets through GetSystemFirmwareTable come from a copy the ACPI stack
 * made at boot.  Rewriting the physical tables therefore leaves that copy
 * untouched, which is why C22 still saw the original ids.  The copy lives in
 * pool and starts with the same 36-byte header the host read, so it is found
 * by exact header match and replaced with the header whose checksum was
 * computed from that very table.  The resident RAM sweep already does exact
 * multi-byte replacement under a write allow-list, so it is reused as-is. */
static int acpi_cache_sweep(const SP_ACPI_ENT* ents, unsigned n, SP_REP* out) {
    SP_RULE* rule;
    unsigned i, k = 0;
    if (!n || !out) return 0;
    rule = (SP_RULE*)calloc(1, sizeof *rule);
    if (!rule) return 0;
    rule->index = 0xFFFFFFFFu;
    /* Bit 30 selects the ACPI sweep on the kernel side: only acpi.sys big-pool
     * allocations (Acp?) may be written, so the disk and GPU passes cannot
     * reach the cached firmware-table copy and this pass cannot reach theirs. */
    rule->flags = 0x40000000u;
    for (i = 0; i < n && k < SP_VEC_MAX; ++i) {
        SP_VEC* v = &rule->vec[k];
        v->len = ACPI_HDR_LEN;
        v->tag = 0x41435049u;              /* 'ACPI' */
        memcpy(v->old, ents[i].oldhdr, ACPI_HDR_LEN);
        memcpy(v->newb, ents[i].newhdr, ACPI_HDR_LEN);
        ++k;
    }
    rule->vec_count = k;
    memset(out, 0, sizeof *out);
    k = (unsigned)sp_chan_disk_ram(rule, 1, out, 20000);
    free(rule);
    return k;
}

int sp_acpi_apply(SP_CTX* c, int restore) {
    SP_ACPI_ENT ents[ACPI_TARGETS];
    SP_ACPI_HDR hdr;
    SP_REP rep;
    unsigned n;

    if (restore) {
        sp_journal* j = sp_journal_open(JV_ACPI);
        unsigned kind;
        char* name;
        DWORD type, oldlen, newlen;
        unsigned char *oldv, *newv;
        int absent;
        int sent = 0;
        if (!j) {
            sp_log(SP_LOG_WARN, "acpi: no journal to restore");
            return 0;
        }
        memset(&hdr, 0, sizeof hdr);
        while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                              &newv, &newlen)) {
            if (kind != SP_JK_BLOB || oldlen != ACPI_HDR_LEN ||
                newlen != ACPI_HDR_LEN)
                continue;
            if (!name || strlen(name) < 4) continue;
            if (sent >= (int)ACPI_TARGETS) break;
            memset(&ents[sent], 0, sizeof ents[sent]);
            memcpy(ents[sent].sig, name, 4);
            /* Reverse direction: the live table carries newhdr, the original
             * header is the value to write back. */
            memcpy(ents[sent].oldhdr, newv, ACPI_HDR_LEN);
            memcpy(ents[sent].newhdr, oldv, ACPI_HDR_LEN);
            ++sent;
        }
        sp_journal_close(j);
        if (!sent) {
            sp_journal_remove(JV_ACPI);
            sp_log(SP_LOG_OK, "acpi: nothing left to restore");
            return 1;
        }
        if (!sp_driver_ready()) {
            /* ACPI tables live in RAM: a reboot re-reads them from firmware and
             * the patch is gone.  With no image to talk to, the journal cannot
             * do anything but block the next apply, so drop it. */
            sp_journal_remove(JV_ACPI);
            sp_log(SP_LOG_WARN,
                   "acpi: kernel image is not loaded; the live table patch (if "
                   "any) ends at the next reboot - journal dropped");
            return 1;
        }
        sp_chan_settle(600);
        memset(&rep, 0, sizeof rep);
        if (!sp_chan_acpi(&hdr, ents, (uint32_t)sent, 2, &rep, 5000)) {
            sp_log(SP_LOG_ERR,
                   "acpi: restore request did not reach the kernel image");
            return 0;
        }
        if (rep.status < 0)
            sp_log(SP_LOG_WARN,
                   "acpi: some physical header(s) did not match the journal "
                   "(stage 0x%02X); the API detour is disarmed", rep.stage);
        sp_journal_remove(JV_ACPI);
        sp_log(SP_LOG_OK, "acpi: %d table header(s) restored", sent);
        return 1;
    }

    if (!c->kernel || c->no_driver) {
        sp_log(SP_LOG_WARN,
               "acpi: tables are only reachable through the kernel image; "
               "vector skipped in registry-only mode");
        return 1;
    }
    if (!sp_driver_ready()) {
        sp_log(SP_LOG_ERR,
               "acpi: kernel image is not answering; ACPI ids are not spoofed");
        return 0;
    }

    n = acpi_collect(ents, ACPI_TARGETS);
    if (!n) {
        sp_log(SP_LOG_WARN, "acpi: no target table could be read; skipped");
        return 1;
    }

    if (c->dry_run) {
        unsigned i;
        for (i = 0; i < n; ++i) {
            char ids[24];
            acpi_ids_hex(ents[i].newhdr, ids, sizeof ids);
            sp_log(SP_LOG_INFO, "acpi: would rewrite %.4s -> %s", ents[i].sig,
                   ids);
        }
        return 1;
    }

    {
        sp_journal* j = sp_journal_begin(JV_ACPI);
        unsigned i;
        if (!j) {
            sp_log(SP_LOG_ERR, "acpi: cannot open the journal");
            return 0;
        }
        for (i = 0; i < n; ++i) {
            char tag[8];
            memcpy(tag, ents[i].sig, 4);
            tag[4] = 0;
            if (!sp_journal_blob(j, tag, ents[i].oldhdr,
                                 ACPI_HDR_LEN, ents[i].newhdr, ACPI_HDR_LEN)) {
                sp_journal_abort(j);
                sp_log(SP_LOG_ERR, "acpi: journal write failed");
                return 0;
            }
        }
        if (!sp_journal_commit(j)) {
            sp_log(SP_LOG_ERR, "acpi: journal commit failed");
            return 0;
        }
    }

    sp_chan_settle(600);
    memset(&hdr, 0, sizeof hdr);
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_acpi(&hdr, ents, n, 0, &rep, 5000)) {
        sp_log(SP_LOG_ERR, "acpi: the kernel image did not answer");
        return 0;
    }
    if (rep.status < 0 || rep.hits != rep.length)
        sp_log(SP_LOG_WARN,
               "acpi: physical pass incomplete (found=%u hits=%u drift=%u "
               "stage=0x%02X); the firmware-table API copy verified below is "
               "the one the game reads", rep.length, (unsigned)rep.hits,
               (unsigned)(rep.blocks & 0xFFFFFFFFu), rep.stage);
    /* Low half: drift.  High half: the first four bytes at the export entry
     * when the driver built the reply; done bit 3/4: the hook body ran /
     * rewrote something during the in-kernel checks. */
    {
        unsigned hook_ran = (rep.done & 8u) ? 1u : 0u;
        unsigned hook_wrote = (rep.done & 16u) ? 1u : 0u;
        unsigned nt_armed = (rep.done & 32u) ? 1u : 0u;
        unsigned nt_ran = (rep.done & 64u) ? 1u : 0u;
        unsigned nt_wrote = (rep.done & 128u) ? 1u : 0u;
        unsigned entry = (unsigned)(rep.blocks >> 32);
        SP_REP pool;
        int swept, api_new = 0;
        sp_log(SP_LOG_OK, "acpi: %u table header(s) rewritten, checksums valid",
               rep.length);
        sp_log(SP_LOG_DEBUG,
               "acpi: detours export(armed=%u stage 0x%02X) "
               "ntcls4c(armed=%u stage 0x%02X)",
               rep.done & 1u, rep.reserved & 0xFFu, nt_armed,
               (rep.reserved >> 8) & 0xFFu);
        swept = acpi_cache_sweep(ents, n, &pool);
        if (swept && pool.hits)
            sp_log(SP_LOG_INFO,
                   "acpi: cached table copies patched (hits=%llu, allocs=%llu)",
                   (unsigned long long)pool.hits,
                   (unsigned long long)pool.blocks);
        else if (swept)
            sp_log(SP_LOG_WARN,
                   "acpi: cached copies not found (stage 0x%02X, scanned=%llu "
                   "allocs=%llu)", pool.stage,
                   (unsigned long long)pool.physical,
                   (unsigned long long)pool.blocks);
        else
            sp_log(SP_LOG_WARN, "acpi: cached-copy sweep could not run");
        {
            unsigned char* t = NULL;
            unsigned len = 0;
            if (acpi_read("DSDT", &t, &len)) {
                api_new = len >= ACPI_HDR_LEN &&
                          memcmp(t + ACPI_OFF_OEMID, g_acpi_vendor,
                                 ACPI_OEMID_LEN) == 0;
                free(t);
            }
        }
        if (api_new)
            sp_log(SP_LOG_OK,
                   "acpi: GetSystemFirmwareTable now returns the new ids (the "
                   "API copy matches the patched tables)");
        if (!(rep.done & 1u))
            sp_log(SP_LOG_WARN,
                   "acpi: firmware-table API detour is not armed (stage 0x%02X "
                   "target %p); only the physical tables were patched, so a "
                   "cached read still shows the originals",
                   rep.reserved, (void*)(uintptr_t)rep.physical);
        else if (!(rep.done & 6u)) {
            SP_DIAG dg;
            char sig[5];
            memset(&dg, 0, sizeof dg);
            sp_diag_copy(&dg);
            memcpy(sig, &dg.acpi_sig, 4);
            sig[4] = 0;
            {
                unsigned i;
                for (i = 0; i < 4; ++i)
                    if (sig[i] < 0x20 || sig[i] > 0x7E) sig[i] = '.';
            }
            sp_log(SP_LOG_WARN,
                   "acpi: detour armed (stage 0x%02X target %p) but neither the "
                   "Nt path nor a direct export call returns the new ids "
                   "(export ran=%u rewrote=%u, cls4c armed=%u ran=%u rewrote=%u "
                   "entry=%08X)",
                   rep.reserved, (void*)(uintptr_t)rep.physical, hook_ran,
                   hook_wrote, nt_armed, nt_ran, nt_wrote, entry);
            sp_log(SP_LOG_DEBUG,
                   "acpi: scrub sig=%s used=%u tl=%u sum=0x%02X flags=0x%X "
                   "off=0x%X st=0x%08X call_len=%u",
                   sig, dg.acpi_used, dg.acpi_tl, dg.acpi_sum, dg.acpi_flags,
                   dg.acpi_off, dg.acpi_st, dg.acpi_len);
            sp_log(SP_LOG_DEBUG,
                   "acpi: selfcheck qsi st=0x%08X block=%u ret=%u sig=%08X",
                   dg.acpi_qst, dg.acpi_qlen, dg.acpi_qret, dg.acpi_qsig);
        }
        else if (!(rep.done & 2u))
            sp_log(SP_LOG_WARN,
                   "acpi: the export detour works, but NtQuerySystemInformation "
                   "still returns the originals (stage 0x%02X target %p); the Nt "
                   "handler takes another route",
                   rep.reserved, (void*)(uintptr_t)rep.physical);
        else
            sp_log(SP_LOG_INFO,
                   "acpi: API detour verified in-kernel (NtQuerySystemInformation "
                   "already returns the new ids)");
    }
    /* The gate that matters: every table the game can still read through
     * GetSystemFirmwareTable must carry the new ids.  A physical table that
     * could not be touched is reported above but does not decide this. */
    {
        unsigned i, ok = 0, present = 0;
        for (i = 0; i < n; ++i) {
            unsigned char* t = NULL;
            unsigned len = 0;
            char tag[5];
            memcpy(tag, ents[i].sig, 4);
            tag[4] = 0;
            if (!acpi_read(tag, &t, &len)) continue;
            ++present;
            if (len >= ACPI_HDR_LEN &&
                memcmp(t + ACPI_OFF_OEMID, ents[i].newhdr + ACPI_OFF_OEMID,
                       ACPI_OEMID_LEN) == 0 &&
                memcmp(t + ACPI_OFF_TABLE, ents[i].newhdr + ACPI_OFF_TABLE,
                       ACPI_TABLE_LEN) == 0)
                ++ok;
            else
                sp_log(SP_LOG_WARN, "acpi: API copy of %s still carries the "
                       "original ids", tag);
            free(t);
        }
        if (present && ok != present) {
            sp_log(SP_LOG_ERR, "acpi: the API copy is not rewritten (%u/%u)",
                   ok, present);
            return 0;
        }
        if (present)
            sp_log(SP_LOG_OK, "acpi: API copy rewritten for %u/%u table(s)",
                   ok, present);
    }
    return 1;
}

int sp_acpi_verify(SP_CTX* c) {
    unsigned i;
    unsigned ok = 0, bad = 0, gone = 0;
    char table_id[ACPI_TABLE_LEN];
    (void)c;
    acpi_new_table_id(table_id);
    for (i = 0; i < ACPI_TARGETS; ++i) {
        unsigned char* t = NULL;
        unsigned len = 0;
        if (!acpi_read(g_acpi_targets[i], &t, &len)) {
            ++gone;
            continue;
        }
        if (len >= ACPI_HDR_LEN &&
            memcmp(t + ACPI_OFF_OEMID, g_acpi_vendor, ACPI_OEMID_LEN) == 0 &&
            memcmp(t + ACPI_OFF_TABLE, table_id, ACPI_TABLE_LEN) == 0 &&
            acpi_header_valid(t, len)) {
            ++ok;
        } else {
            char ids[24];
            acpi_ids_hex(t, ids, sizeof ids);
            sp_log(SP_LOG_WARN, "acpi: %.4s still %s", g_acpi_targets[i], ids);
            ++bad;
        }
        free(t);
    }
    sp_log((!bad && ok) ? SP_LOG_OK : SP_LOG_WARN,
           "acpi: SPOOFED=%u ORIGINAL/CHANGED=%u ABSENT=%u", ok, bad, gone);
    return (int)bad;
}
