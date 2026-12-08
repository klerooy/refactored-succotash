/* spoof_efi.c - EAC's UEFI offline unique-id seed (G4).
 *
 * EasyAntiCheat reads the non-volatile UEFI variable
 *
 *     OfflineUniqueIDRandomSeed
 *     vendor GUID {eaec226f-c9a3-477a-a826-ddc716cdc0e3}
 *
 * through GetFirmwareEnvironmentVariable / NtQuerySystemEnvironmentValueEx.
 * The value is a 32-byte random seed EAC writes on the first launch and keeps
 * for the life of the machine: it is outside the disk, the SMBIOS tables and
 * every registry mirror, so it survives all of them and still names the
 * original installation.  Rewriting it in place changes the offline id EAC
 * derives without touching Secure Boot or the boot chain.
 *
 * Only the in-place rewrite is done.  The variable is present only after EAC
 * has run once; on a machine where it is absent there is nothing that links
 * the accounts and the vector reports that and leaves the firmware alone.
 *
 * The old value is journaled before the write and the write is read back, so
 * a failed or truncated update is visible and `restore` can put the firmware
 * value back.  The write needs SeSystemEnvironmentPrivilege and an elevated
 * process; both are attempted here and reported when missing.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <winternl.h>   /* UNICODE_STRING for the Nt* EFI prototypes */

/* {eaec226f-c9a3-477a-a826-ddc716cdc0e3} */
static const GUID g_efi_guid = {
    0xeaec226f, 0xc9a3, 0x477a,
    { 0xa8, 0x26, 0xdd, 0xc7, 0x16, 0xcd, 0xc0, 0xe3 }
};
#define EFI_SEED_PATH "{eaec226f-c9a3-477a-a826-ddc716cdc0e3}"
#define EFI_SEED_NAME "OfflineUniqueIDRandomSeed"

#define SP_STATUS_SUCCESS           0L
#define SP_STATUS_BUFFER_TOO_SMALL  ((LONG)0xC0000023L)
#define SP_STATUS_VARIABLE_NOT_FOUND ((LONG)0xC0000100L)

typedef LONG (NTAPI *SP_NT_QUERY_EFI)(PUNICODE_STRING, LPGUID, PVOID,
                                      PULONG, PULONG);
typedef LONG (NTAPI *SP_NT_SET_EFI)(PUNICODE_STRING, LPGUID, PVOID, ULONG,
                                    ULONG);

static SP_NT_QUERY_EFI g_efi_query;
static SP_NT_SET_EFI g_efi_set;
static int g_efi_loaded;

static int efi_load(void) {
    HMODULE ntdll;
    if (g_efi_loaded) return g_efi_query && g_efi_set;
    g_efi_loaded = 1;
    ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) ntdll = LoadLibraryA("ntdll.dll");
    if (!ntdll) return 0;
    g_efi_query = (SP_NT_QUERY_EFI)(void*)GetProcAddress(
        ntdll, "NtQuerySystemEnvironmentValueEx");
    g_efi_set = (SP_NT_SET_EFI)(void*)GetProcAddress(
        ntdll, "NtSetSystemEnvironmentValueEx");
    return g_efi_query && g_efi_set;
}

/* NtSetSystemEnvironmentValueEx refuses the write without this privilege, and
 * an elevated token starts with it disabled. */
static int efi_enable_privilege(void) {
    HANDLE tok;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    int ok = 0;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return 0;
    if (LookupPrivilegeValueA(NULL, "SeSystemEnvironmentPrivilege", &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL))
            ok = GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

static void efi_name(UNICODE_STRING* u) {
    static const wchar_t name[] = L"OfflineUniqueIDRandomSeed";
    u->Length = (USHORT)((sizeof name / sizeof name[0]) - 1) * sizeof(wchar_t);
    u->MaximumLength = (USHORT)(u->Length + sizeof(wchar_t));
    u->Buffer = (PWSTR)name;
}

/* 1 = the variable exists and its value is in *out (caller frees), 0 = absent,
 * -1 = the query could not be made (API missing or access denied). */
static int efi_read(void** out, DWORD* outlen, DWORD* attr) {
    UNICODE_STRING u;
    ULONG need = 0, a = 0;
    LONG st;
    void* buf;

    *out = NULL;
    *outlen = 0;
    if (attr) *attr = 0;
    if (!efi_load()) return -1;
    /* Reading needs SeSystemEnvironmentPrivilege as well; an elevated token
     * starts with every privilege disabled. */
    if (!efi_enable_privilege()) {
        sp_log(SP_LOG_DEBUG, "efi: SeSystemEnvironmentPrivilege unavailable");
        return -1;
    }
    efi_name(&u);
    st = g_efi_query(&u, (LPGUID)&g_efi_guid, NULL, &need, &a);
    if (st == SP_STATUS_VARIABLE_NOT_FOUND) return 0;
    if (st != SP_STATUS_BUFFER_TOO_SMALL && st != SP_STATUS_SUCCESS) {
        sp_log(SP_LOG_DEBUG, "efi: query seed length -> 0x%08X", (unsigned)st);
        return -1;
    }
    if (!need || need > 4096) return 0;
    buf = malloc(need);
    if (!buf) return -1;
    st = g_efi_query(&u, (LPGUID)&g_efi_guid, buf, &need, &a);
    if (st != SP_STATUS_SUCCESS) {
        sp_log(SP_LOG_DEBUG, "efi: query seed -> 0x%08X", (unsigned)st);
        free(buf);
        return st == SP_STATUS_VARIABLE_NOT_FOUND ? 0 : -1;
    }
    *out = buf;
    *outlen = need;
    if (attr) *attr = a;
    return 1;
}

int sp_efi_seed_present(DWORD* len, DWORD* attr) {
    void* v = NULL;
    DWORD n = 0, a = 0;
    int r = efi_read(&v, &n, &a);
    free(v);
    if (r <= 0) return 0;
    if (len) *len = n;
    if (attr) *attr = a;
    return 1;
}

static int efi_write(const void* data, DWORD len, DWORD attr) {
    UNICODE_STRING u;
    LONG st;
    if (!efi_load() || !efi_enable_privilege()) return 0;
    efi_name(&u);
    st = g_efi_set(&u, (LPGUID)&g_efi_guid, (PVOID)data, len, attr);
    if (st != SP_STATUS_SUCCESS) {
        sp_log(SP_LOG_DEBUG, "efi: set seed -> 0x%08X", (unsigned)st);
        return 0;
    }
    return 1;
}

/* Delete is "already absent counts": a variable the firmware has dropped is the
 * state the journal asked for. */
static int efi_delete(void) {
    void* v = NULL;
    DWORD n = 0, a = 0;
    int gone;
    if (efi_write(NULL, 0, 0)) return 1;
    gone = efi_read(&v, &n, &a) == 0;
    free(v);
    return gone;
}

/* First bytes of a buffer as hex, for the before/after line. */
static void efi_hex(const unsigned char* in, DWORD n, char* out, size_t cap) {
    DWORD i, k = 0;
    if (!cap) return;
    out[0] = 0;
    for (i = 0; i < n && k + 3 < cap; ++i)
        k += (DWORD)sprintf_s(out + k, cap - k, "%02X", in[i]);
}

int sp_efi_apply(SP_CTX* c, int restore) {
    if (restore) {
        sp_journal* j = sp_journal_open(JV_EFI);
        unsigned kind, seen = 0, restored = 0, failed = 0, drift = 0;
        char* name;
        DWORD type, oldlen, newlen;
        unsigned char *oldv, *newv;
        int absent;
        void* live = NULL;
        DWORD livelen = 0, liveattr = 0;
        int live_ok;

        if (!j) {
            sp_log(SP_LOG_WARN, "efi: no journal to restore");
            return 0;
        }
        live_ok = efi_read(&live, &livelen, &liveattr);
        while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen,
                              &absent, &newv, &newlen)) {
            int has;
            char full[1024];
            char *path, *val;
            if (kind != SP_JK_REG) continue;
            ++seen;
            strcpy_s(full, sizeof full, name);
            if (!sp_journal_parts(full, &path, &val)) val = name;
            has = live_ok > 0;
            if (has && livelen == newlen && liveattr == type &&
                memcmp(live, newv, newlen) == 0) {
                if (absent) {
                    if (efi_delete()) ++restored;
                    else ++failed;
                } else if (efi_write(oldv, oldlen, type)) {
                    ++restored;
                } else {
                    ++failed;
                }
            } else if (!has && absent) {
                ++restored;                     /* already absent */
            } else if (has && !absent && livelen == oldlen &&
                       memcmp(live, oldv, oldlen) == 0) {
                ++restored;                     /* already original */
            } else {
                ++drift;
                sp_log(SP_LOG_WARN,
                       "efi: %s\\%s drifted (changed outside the spoofer)",
                       path, val);
                if (c->force) {
                    if (absent) {
                        if (efi_delete()) ++restored;
                        else ++failed;
                    } else if (efi_write(oldv, oldlen, type)) {
                        ++restored;
                    } else {
                        ++failed;
                    }
                }
            }
        }
        sp_journal_close(j);
        free(live);
        if (!seen) {
            sp_log(SP_LOG_WARN, "efi: journal has no seed record");
            return 0;
        }
        if (failed) {
            sp_log(SP_LOG_ERR,
                   "efi: %u restore write(s) failed; journal kept", failed);
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "efi: %u value(s) drifted; journal kept (use --force)", drift);
            return 0;
        }
        sp_journal_remove(JV_EFI);
        sp_log(SP_LOG_OK, "efi: restored %u seed value(s), drift=%u",
               restored, drift);
        return 1;
    }

    {
        void* old = NULL;
        DWORD oldlen = 0, attr = 0;
        unsigned char seed[64];
        char before[25] = "", after[25] = "";
        sp_journal* j;
        int have = efi_read(&old, &oldlen, &attr);
        DWORD len;

        if (have < 0) {
            sp_log(SP_LOG_WARN,
                   "efi: cannot query %s (NtQuerySystemEnvironmentValueEx "
                   "unavailable or access denied); run elevated", EFI_SEED_NAME);
            return 1;              /* nothing provable; not an identity leak here */
        }
        if (have == 0) {
            sp_log(SP_LOG_INFO,
                   "efi: %s is absent (EAC has not provisioned it); nothing to "
                   "rewrite", EFI_SEED_NAME);
            return 1;
        }
        if (oldlen < 8 || oldlen > sizeof seed) {
            sp_log(SP_LOG_WARN,
                   "efi: %s has an unexpected length (%lu); leaving it alone",
                   EFI_SEED_NAME, (unsigned long)oldlen);
            free(old);
            return 1;
        }
        len = oldlen;
        if (len != 32)
            sp_log(SP_LOG_WARN,
                   "efi: %s is %lu bytes (EAC writes 32); keeping the size",
                   EFI_SEED_NAME, (unsigned long)len);

        efi_hex((const unsigned char*)old, len < 8 ? len : 8, before,
                sizeof before);
        if (!attr) attr = 0x7;      /* NV | BOOTSERVICE | RUNTIME */

        sp_id_reset("efi-seed");
        sp_id_bytes(seed, len);
        efi_hex(seed, len < 8 ? len : 8, after, sizeof after);

        if (c->dry_run) {
            sp_log(SP_LOG_INFO,
                   "efi: %s (%lu bytes) %s... -> %s...", EFI_SEED_NAME,
                   (unsigned long)len, before, after);
            free(old);
            return 1;
        }

        j = sp_journal_begin(JV_EFI);
        if (!j) {
            sp_log(SP_LOG_ERR, "efi: journal alloc failed");
            free(old);
            return 0;
        }
        if (!sp_journal_reg(j, EFI_SEED_PATH, EFI_SEED_NAME, attr,
                            old, oldlen, 0, seed, len) ||
            !sp_journal_commit(j)) {
            sp_journal_abort(j);
            sp_log(SP_LOG_ERR, "efi: journal write failed; firmware untouched");
            free(old);
            return 0;
        }
        free(old);

        if (!efi_write(seed, len, attr)) {
            sp_journal_remove(JV_EFI);
            sp_log(SP_LOG_ERR,
                   "efi: %s write failed (SeSystemEnvironmentPrivilege or "
                   "firmware write protection); value unchanged", EFI_SEED_NAME);
            return 0;
        }

        /* Read back: a firmware that silently ignores the write must not be
         * reported as applied. */
        {
            void* chk = NULL;
            DWORD chklen = 0, chkattr = 0;
            int ok = efi_read(&chk, &chklen, &chkattr) > 0 &&
                     chklen == len && memcmp(chk, seed, len) == 0;
            free(chk);
            if (!ok) {
                sp_log(SP_LOG_ERR,
                       "efi: %s did not read back as written (journal kept; "
                       "run restore --force to settle it)", EFI_SEED_NAME);
                return 0;
            }
        }
        sp_log(SP_LOG_OK,
               "efi: %s %lu byte(s) %s... -> %s... (rewritten, journaled)",
               EFI_SEED_NAME, (unsigned long)len, before, after);
        return 1;
    }
}

int sp_efi_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_EFI);
    unsigned kind, spoofed = 0, original = 0, changed = 0, unreadable = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    void* live = NULL;
    DWORD livelen = 0, liveattr = 0;
    int live_ok;
    (void)c;

    if (!j) {
        sp_log(SP_LOG_WARN, "efi: no journal to verify");
        return 0;
    }
    live_ok = efi_read(&live, &livelen, &liveattr);
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen,
                          &absent, &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        if (kind != SP_JK_REG) continue;
        strcpy_s(full, sizeof full, name);
        if (!sp_journal_parts(full, &path, &val)) val = name;
        if (live_ok < 0) {
            sp_log(SP_LOG_WARN, "efi: %s\\%s unreadable (run elevated)",
                   path, val);
            ++unreadable;
        } else if (live_ok == 0) {
            sp_log(SP_LOG_WARN, "efi: %s\\%s is gone", path, val);
            ++changed;
        } else if (livelen == newlen && memcmp(live, newv, newlen) == 0) {
            ++spoofed;
        } else if (livelen == oldlen && memcmp(live, oldv, oldlen) == 0) {
            ++original;
        } else {
            ++changed;
        }
    }
    sp_journal_close(j);
    free(live);
    sp_log((spoofed && !changed && !unreadable) ? SP_LOG_OK : SP_LOG_WARN,
           "efi: SPOOFED=%u ORIGINAL=%u CHANGED=%u UNREADABLE=%u",
           spoofed, original, changed, unreadable);
    return (int)(original + changed + unreadable);
}

/* ---- G5: Boot0000 HD() partition GUID ---------------------------------- */
/* {8be4df61-93ca-11d2-aa0d-00e098032b8c} */
static const GUID g_efi_global = {
    0x8be4df61, 0x93ca, 0x11d2,
    { 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c }
};

static void efi_boot_name(UNICODE_STRING* u) {
    static const wchar_t name[] = L"Boot0000";
    u->Length = (USHORT)((sizeof name / sizeof name[0]) - 1) * sizeof(wchar_t);
    u->MaximumLength = (USHORT)(u->Length + sizeof(wchar_t));
    u->Buffer = (PWSTR)name;
}

/* 1 = Boot0000 read (out holds the raw EFI_LOAD_OPTION), 0 = absent,
 * -1 = unreadable.  attr is optional.  cap must cover the 0x58-byte minimum
 * plus a descriptor; Boot0000 is a single load option and stays under 512. */
static int efi_boot_read(unsigned char* out, DWORD cap, DWORD* outlen,
                         DWORD* attr) {
    UNICODE_STRING u;
    ULONG need = cap, a = 0;
    LONG st;
    if (!out || cap < 0x58) return -1;
    if (!efi_load()) return -1;
    /* The read needs SeSystemEnvironmentPrivilege; an elevated token starts
     * with it disabled, and the apply path may not have touched the seed
     * vector (--no-efi), so enable it here instead of relying on an earlier
     * call in the same process. */
    if (!efi_enable_privilege()) {
        sp_log(SP_LOG_DEBUG, "boot: SeSystemEnvironmentPrivilege unavailable");
        return -1;
    }
    efi_boot_name(&u);
    st = g_efi_query(&u, (LPGUID)&g_efi_global, out, &need, &a);
    if (st == SP_STATUS_VARIABLE_NOT_FOUND) return 0;
    if (st == SP_STATUS_BUFFER_TOO_SMALL) {
        /* A vendor firmware can grow Boot0000 past the caller buffer; report
         * the size instead of guessing so the caller can grow and retry. */
        sp_log(SP_LOG_DEBUG, "boot: Boot0000 needs %lu bytes (cap %lu)",
               (unsigned long)need, (unsigned long)cap);
        return -1;
    }
    if (st != SP_STATUS_SUCCESS) {
        sp_log(SP_LOG_DEBUG, "boot: query Boot0000 -> 0x%08X", (unsigned)st);
        return -1;
    }
    if (outlen) *outlen = need;
    if (attr) *attr = a;
    return 1;
}

/* Deterministic per seed, so --new-id rotates the replacement too. */
int sp_efi_boot_guid(unsigned char out[16]) {
    if (!out) return 0;
    sp_id_reset("efi-boot0000");
    sp_id_bytes(out, 16);
    /* RFC 4122 version/variant bits, which GPT GUIDs normally carry. */
    out[6] = (unsigned char)((out[6] & 0x0F) | 0x40);
    out[8] = (unsigned char)((out[8] & 0x3F) | 0x80);
    return 1;
}

static void efi_guid_hex(const unsigned char* g, char* out, size_t cap) {
    if (!out || cap < 17) return;
    sprintf_s(out, cap, "%02X%02X%02X%02X%02X%02X%02X%02X",
              g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7]);
}

static void efi_hexdump(const unsigned char* p, unsigned n, char* out,
                        size_t cap) {
    unsigned i;
    if (!out || cap < 1) return;
    out[0] = 0;
    for (i = 0; i < n && (size_t)(i * 2 + 3) <= cap; ++i)
        sprintf_s(out + i * 2, cap - i * 2, "%02X", p[i]);
}

/* Offset of the Media HD() device-path node inside a raw EFI_LOAD_OPTION.
 * The description before it is a NUL-terminated UTF-16 label whose length
 * depends on the boot entry's name, so the node - not a fixed 0x48 - is the
 * only stable locator for the GPT partition GUID at node+0x18. */
static unsigned efi_node_off(const unsigned char* p, unsigned n) {
    unsigned i, lim = n < 0x100 ? n : 0x100;
    for (i = 0; p && i + 0x28 <= lim; ++i)
        if (p[i] == 0x04 && p[i + 1] == 0x01 && p[i + 2] == 0x2A) return i;
    return 0xFFFFFFFFu;
}

/* Read Boot0000 and return its current partition GUID in out[16].
 * 1 = present, 0 = absent, -1 = unreadable or short. */
static int efi_boot_current(unsigned char out[16]) {
    unsigned char buf[512];
    DWORD n = 0;
    unsigned off;
    int r = efi_boot_read(buf, sizeof buf, &n, NULL);
    if (r <= 0) return r;
    off = efi_node_off(buf, n);
    if (off == 0xFFFFFFFFu || off + 0x28 > n) return -1;
    memcpy(out, buf + off + 0x18, 16);
    return 1;
}

static SP_DIAG g_boot_diag;
static int g_boot_diag_ok;
static uint32_t g_boot_calls;
static SP_REP g_boot_last;

/* Ask the resident image to read Boot0000 on its own System token and return
 * the 16 GUID bytes.  The polling worker runs as SYSTEM, so this does not
 * depend on the console token holding SeSystemEnvironmentPrivilege, and the
 * call passes through the detour, which means it reports exactly the view a
 * game's kernel driver gets.  1 = read, -1 = no image or the read failed. */
static int efi_boot_kread(unsigned char out[16]) {
    SP_EFI_HDR h;
    SP_REP rep;
    if (!sp_driver_ready()) return -1;
    memset(&h, 0, sizeof h);
    h.enable = 6;                    /* driver-side read, no state change */
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_efi(&h, &rep, 3000)) {
        sp_log(SP_LOG_DEBUG, "boot: kernel read timed out");
        return -1;
    }
    /* Keep the rewrite diagnostics from this call: a later disarm reply
     * overwrites the shared block before apply can report it. */
    g_boot_diag_ok = sp_diag_copy(&g_boot_diag);
    g_boot_calls = rep.done;
    if (rep.status < 0) {
        sp_log(SP_LOG_DEBUG,
               "boot: kernel read -> status 0x%08X stage 0x%02X done 0x%08X "
               "reserved %u", (unsigned)rep.status, rep.stage, rep.done,
               rep.reserved);
        return -1;
    }
    if (rep.stage != 0xA0 || !rep.reserved) {
        sp_log(SP_LOG_DEBUG,
               "boot: kernel read stage 0x%02X reserved %u (not a read reply)",
               rep.stage, rep.reserved);
        return -1;
    }
    /* done = hook bodies entered by this call: low byte system-call worker,
     * high byte Ex export.  A successful read with done == 0 means the reply
     * did not pass through the detour. */
    if (!rep.done)
        sp_log(SP_LOG_DEBUG,
               "boot: kernel read returned through no detour (jump not taken)");
    g_boot_last = rep;
    memcpy(out, &rep.hits, 8);
    memcpy(out + 8, &rep.blocks, 8);
    return 1;
}

/* Run the rewrite logic in the driver on a synthetic LOAD_OPTION that carries
 * the armed old GUID at the HD-node position.  If this reports a hit but the
 * real read does not, the search is fine and the arguments/length are wrong. */
static void efi_boot_selftest(void) {
    SP_EFI_HDR h;
    SP_REP rep;
    unsigned char v[16];
    char hex[24] = "";
    if (!sp_driver_ready()) return;
    memset(&h, 0, sizeof h);
    h.enable = 7;
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_efi(&h, &rep, 3000) || rep.status < 0 || rep.stage != 0xA0) {
        sp_log(SP_LOG_WARN,
               "boot: rewrite self-test did not run (status 0x%08X stage 0x%02X)",
               (unsigned)rep.status, rep.stage);
        return;
    }
    memcpy(v, &rep.hits, 8);
    memcpy(v + 8, &rep.blocks, 8);
    efi_guid_hex(v, hex, sizeof hex);
    sp_log(SP_LOG_INFO,
           "boot: rewrite self-test hits=%u off=%d n=%u named=%u guid=%u "
           "armed=%u old_set=%u -> %s",
           rep.length, (int)(int32_t)(rep.physical >> 32), rep.reserved,
           rep.done & 1u, (rep.done >> 1) & 1u, (rep.done >> 2) & 1u,
           (rep.done >> 3) & 1u, hex);
}

void sp_efi_boot_scan(void) {
    unsigned char g[16];
    char hex[24] = "";
    int r = efi_boot_kread(g);
    if (r < 0) r = efi_boot_current(g);
    if (r == 1) {
        efi_guid_hex(g, hex, sizeof hex);
        sp_log(SP_LOG_INFO, "boot: Boot0000 GPT partition GUID %s...", hex);
    } else if (r == 0) {
        sp_log(SP_LOG_INFO, "boot: Boot0000 is absent");
    } else {
        sp_log(SP_LOG_WARN, "boot: Boot0000 unreadable or shorter than 0x58");
    }
}

/* Journal the arm so the next restore knows to remove the detour.  The record
 * is a marker plus the GUID; there is no firmware value to roll back. */
static int efi_boot_journal(const unsigned char guid[16]) {
    sp_journal* j = sp_journal_begin(JV_BOOT);
    if (!j || !sp_journal_blob(j, "boot0000", guid, 16, guid, 16) ||
        !sp_journal_commit(j)) {
        if (j) sp_journal_abort(j);
        return 0;
    }
    return 1;
}

int sp_efi_boot_apply(SP_CTX* c, int restore) {
    unsigned char guid[16];
    unsigned char oldg[16];
    int have_old = 0;
    SP_EFI_HDR h;
    SP_REP rep;

    if (restore) {
        if (!sp_driver_ready()) {
            sp_journal_remove(JV_BOOT);
            sp_log(SP_LOG_INFO, "boot: no kernel image to disarm");
            return 1;
        }
        memset(&h, 0, sizeof h);
        h.enable = 0;
        memset(&rep, 0, sizeof rep);
        if (!sp_chan_efi(&h, &rep, 3000) || rep.status < 0) {
            sp_log(SP_LOG_WARN, "boot: detour could not be removed");
            return 0;
        }
        sp_journal_remove(JV_BOOT);
        sp_log(SP_LOG_OK, "boot: detour removed");
        return 1;
    }

    if (!c->kernel || c->no_driver) {
        sp_log(SP_LOG_WARN,
               "boot: Boot0000 is only reachable through the kernel detour; "
               "vector skipped in registry-only mode");
        return 1;
    }
    if (!sp_driver_ready()) {
        sp_log(SP_LOG_ERR,
               "boot: kernel image is not answering; Boot0000 is not spoofed");
        return 0;
    }
    sp_efi_boot_guid(guid);
    /* Capture the value the variable currently carries.  The driver uses it as
     * a search key inside the returned buffer, so the rewrite does not depend
     * on the LOAD_OPTION layout (description length, node order) matching this
     * firmware. */
    memset(oldg, 0, sizeof oldg);
    have_old = efi_boot_kread(oldg) == 1 || efi_boot_current(oldg) == 1;
    {
        char hex[24] = "";
        efi_guid_hex(guid, hex, sizeof hex);
        if (c->dry_run) {
            sp_log(SP_LOG_INFO,
                   "boot: would arm the Boot0000 detour with GPT GUID %s...",
                   hex);
            return 1;
        }
        {
            unsigned char cur[16], kcur[16];
            uint32_t hooks = 0, ntst = 0;
            unsigned long long hits = 0;
            int attempt, r = -1, kr = -1;
            for (attempt = 0; attempt < 4; ++attempt) {
                SP_EFI_HDR hp;
                SP_REP rp;
                /* Let the newest image take the channel: an older instance
                 * removes its hooks as soon as it notices the new generation,
                 * so a request it answered would be disarmed a moment later. */
                sp_chan_settle(600);
                memset(&h, 0, sizeof h);
                h.enable = 1;
                memcpy(h.guid, guid, 16);
                if (have_old) memcpy(h.old, oldg, 16);
                memset(&rep, 0, sizeof rep);
                if (!sp_chan_efi(&h, &rep, 3000) || rep.status < 0 ||
                    rep.length == 0) {
                    /* ST_EFI_NOP means this ntoskrnl's Nt implementation did
                     * not match any accepted prologue.  Nothing was written, so
                     * the vector is skipped instead of failing the whole apply;
                     * preflight will name it because no journal exists. */
                    {
                        SP_DIAG dg;
                        char ntp[17];
                        memset(&dg, 0, sizeof dg);
                        sp_diag_copy(&dg);
                        efi_hexdump(dg.nt_pro, 8, ntp, sizeof ntp);
                        sp_log(SP_LOG_WARN,
                               "boot: detour not installed (stage 0x%02X target "
                               "%p); Boot0000 GUID stays real - G5 unavailable "
                               "on this build",
                               rep.stage, (void*)(uintptr_t)rep.physical);
                        sp_log(SP_LOG_DEBUG, "boot: nt rva=%08X pro=%s",
                               dg.nt_rva, ntp);
                    }
                    return 1;
                }
                hooks = rep.length;
                ntst = rep.reserved;
                hits = (unsigned long long)rep.hits;
                /* Confirm the image that currently owns the channel is the one
                 * holding the detour.  A newer instance that arrived during the
                 * arm answers the probe with installed=0, and the loop arms it
                 * instead of leaving the vector silently disarmed. */
                memset(&hp, 0, sizeof hp);
                hp.enable = 2;
                memcpy(hp.guid, guid, 16);
                memset(&rp, 0, sizeof rp);
                if (!(sp_chan_efi(&hp, &rp, 3000) && rp.status >= 0 &&
                      rp.length >= 1)) {
                    sp_log(SP_LOG_DEBUG,
                           "boot: detour lost to a newer image; re-arming");
                    continue;
                }
                efi_boot_selftest();
                r = efi_boot_current(cur);
                kr = efi_boot_kread(kcur);
                if ((r == 1 && memcmp(cur, guid, 16) == 0) ||
                    (kr == 1 && memcmp(kcur, guid, 16) == 0)) {
                    if (!efi_boot_journal(guid)) {
                        SP_EFI_HDR off;
                        SP_REP rr;
                        memset(&off, 0, sizeof off);
                        memset(&rr, 0, sizeof rr);
                        (void)sp_chan_efi(&off, &rr, 3000);
                        sp_log(SP_LOG_ERR,
                               "boot: detour was armed but could not be "
                               "journaled; the detour has been removed again");
                        return 0;
                    }
                    sp_log(SP_LOG_OK,
                           "boot: Boot0000 GPT GUID %s... (detour armed, "
                           "hooks=%u, hits=%llu, read user=%d kernel=%d)",
                           hex, hooks, hits, r, kr);
                    return 1;
                }
                if (r < 0 && kr < 0) {
                    /* The jump is in and the detour is journaled, but no reader
                     * in this process can see the variable to confirm it.  Keep
                     * it armed so verify/preflight can check through the driver
                     * and restore can disarm it. */
                    if (!efi_boot_journal(guid)) {
                        SP_EFI_HDR off;
                        SP_REP rr;
                        memset(&off, 0, sizeof off);
                        memset(&rr, 0, sizeof rr);
                        (void)sp_chan_efi(&off, &rr, 3000);
                        sp_log(SP_LOG_ERR,
                               "boot: detour was armed but could not be "
                               "journaled; the detour has been removed again");
                        return 0;
                    }
                    sp_log(SP_LOG_WARN,
                           "boot: detour armed (hooks=%u, nt stage 0x%02X) but "
                           "Boot0000 could not be re-read (user=%d kernel=%d); "
                           "left armed and journaled", hooks, ntst, r, kr);
                    return 1;
                }
                /* The detour is armed and the variable is readable, but it
                 * still carries the old value.  That is the case the earlier
                 * single-shot build treated as a hard failure; the arm is
                 * cheap and idempotent, so remove it and try again in case the
                 * hook was installed after the reader had already cached the
                 * function, or an outgoing image removed it in the window. */
                {
                    SP_EFI_HDR off;
                    SP_REP rr;
                    memset(&off, 0, sizeof off);
                    memset(&rr, 0, sizeof rr);
                    (void)sp_chan_efi(&off, &rr, 3000);
                }
                sp_log(SP_LOG_DEBUG,
                       "boot: detour armed (hooks=%u) but the read still "
                       "returns the old GUID; re-arming (attempt %d)",
                       hooks, attempt + 1);
            }
            sp_log(SP_LOG_ERR,
                   "boot: detour armed (hooks=%u, nt stage 0x%02X) but Boot0000 "
                   "still reads the old GUID (user=%d kernel=%d); detour "
                   "removed again", hooks, ntst, r, kr);
            if (kr >= 0 && g_boot_diag_ok) {
                char dump[3 * 0x20 + 1];
                char nm[3 * 0x28 + 1];
                char ntp[17];
                uint32_t node = 0;
                memcpy(&node, g_boot_diag.efi_buf + 0x30, 4);
                efi_hexdump(g_boot_diag.efi_buf, 0x20, dump, sizeof dump);
                efi_hexdump(g_boot_diag.efi_name, 0x28, nm, sizeof nm);
                efi_hexdump(g_boot_diag.nt_pro, 8, ntp, sizeof ntp);
                sp_log(SP_LOG_DEBUG,
                       "boot: rewrite seen=%u named=%u rsn=%u name_len=%u "
                       "off=%d flags=%u calls=%u buf=%s nt=%08X:%s",
                       g_boot_diag.efi_seen, g_boot_diag.efi_named,
                       g_boot_diag.efi_rsn, g_boot_diag.efi_len,
                       g_boot_diag.efi_off == 0xFFFFFFFFu
                           ? -1 : (int)g_boot_diag.efi_off,
                       g_boot_diag.efi_n, g_boot_calls, dump,
                       g_boot_diag.nt_rva, ntp);
                if (g_boot_diag.efi_seen && !g_boot_diag.efi_named)
                    sp_log(SP_LOG_DEBUG, "boot: query args %s node=%u", nm, node);
            }
            if (kr >= 0)
                sp_log(SP_LOG_DEBUG,
                       "boot: kernel read diag n=%u hits=%u named=%u guid=%u "
                       "armed=%u old_set=%u off=%d name_len=%u via_nt=%u",
                       g_boot_last.length & 0xFFFFu,
                       (g_boot_last.length >> 16) & 0xFu,
                       (g_boot_last.length >> 20) & 1u,
                       (g_boot_last.length >> 21) & 1u,
                       (g_boot_last.length >> 22) & 1u,
                       (g_boot_last.length >> 23) & 1u,
                       (int)(int32_t)(g_boot_last.physical >> 32),
                       (unsigned)(g_boot_last.physical & 0xFFFFu),
                       (g_boot_last.length >> 24) & 1u);
            return 0;
        }
    }
}

int sp_efi_boot_verify(SP_CTX* c) {
    unsigned char guid[16], cur[16];
    SP_EFI_HDR h;
    SP_REP rep;
    int r;
    (void)c;
    if (!sp_driver_ready()) {
        sp_log(SP_LOG_WARN,
               "boot: kernel image not loaded; Boot0000 detour is not active");
        return 1;
    }
    sp_efi_boot_guid(guid);
    /* enable=2 is a probe: report whether the detour is armed without
     * installing it, so a read-only verify has no side effect. */
    memset(&h, 0, sizeof h);
    h.enable = 2;
    memcpy(h.guid, guid, 16);
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_efi(&h, &rep, 3000) || rep.status < 0 || rep.length == 0) {
        sp_log(SP_LOG_WARN, "boot: detour is not armed (stage 0x%02X)",
               rep.stage);
        return 1;
    }
    {
        unsigned nt_calls = (unsigned)(rep.blocks & 0xFFFFFFFFu);
        unsigned ex_calls = (unsigned)(rep.blocks >> 32);
        unsigned nt_patch = (unsigned)(rep.hits & 0xFFFFFFFFu);
        unsigned ex_patch = (unsigned)(rep.hits >> 32);
        unsigned nt_stage = rep.reserved & 0xFFu;
        unsigned ex_stage = (rep.reserved >> 8) & 0xFFu;
        sp_log(SP_LOG_DEBUG,
               "boot: probe hooks=%u nt(stage=0x%02X calls=%u patches=%u%s) "
               "ex(stage=0x%02X calls=%u patches=%u) nt_rva=%08X",
               rep.length, nt_stage, nt_calls, nt_patch,
               nt_stage == 0xA9 ? " covered-by-ex" : "", ex_stage, ex_calls,
               ex_patch, rep.done);
    }
    memcpy(h.guid, guid, 16);
    /* Prefer the driver's own read: it runs on the System token and passes
     * through the detour, so it is the view the game sees. */
    r = efi_boot_kread(cur);
    if (r < 0) r = efi_boot_current(cur);
    if (r == 1 && memcmp(cur, guid, 16) == 0) {
        sp_log(SP_LOG_OK, "boot: SPOOFED (Boot0000 GUID, hits=%llu)",
               (unsigned long long)(rep.hits & 0xFFFFFFFFu));
        return 0;
    }
    sp_log(SP_LOG_WARN,
           "boot: ORIGINAL/CHANGED (read=%d, patches=%llu/%llu)", r,
           (unsigned long long)(rep.hits >> 32),
           (unsigned long long)(rep.hits & 0xFFFFFFFFu));
    return 1;
}
