/* spoof_disk.c - disk identity vector (PnP cache + optional kernel hook).
 *
 * User side enumerates physical drives through IOCTL_STORAGE_QUERY_PROPERTY,
 * keeps the exact strings the storage stack returns, and generates same-length
 * replacements.  Without a kernel hook the IOCTL descriptor cannot be changed,
 * so this vector rewrites the PnP cache that WMI, SetupAPI and Win32_DiskDrive
 * read (FriendlyName / DeviceDesc / Model).  The raw serial returned by
 * IOCTL_STORAGE_QUERY_PROPERTY stays real; verify reports that honestly.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

/* The SDK headers give the request/reply layouts and device-control codes that
 * this machine's storage stack actually accepts.  Including them also keeps the
 * ctldev values out of the source (the older numbers in the task brief are not
 * the ones classpnp dispatches on). */
#include <winioctl.h>
#include <ntddstor.h>
#include <ntddscsi.h>

/* Property ids, spelled out because the enum names have moved between SDK
 * revisions.  StorageDeviceProperty=0, StorageDeviceIdProperty=2,
 * StorageDeviceUniqueIdProperty=3, StorageAdapterProtocolSpecificProperty=49,
 * StorageDeviceProtocolSpecificProperty=50; all verified against 10.0.26100. */
#define SP_STORAGE_DEVICE        0u
#define SP_STORAGE_DEVICE_ID     2u
#define SP_STORAGE_DEVICE_UNIQ   3u
#define SP_STORAGE_DEVICE_PROTO  50u
#define SP_STORAGE_ADAPTER_PROTO 49u
#define SP_PROTO_NVME            3u
#define SP_NVME_IDENTIFY         1u      /* NVMeDataTypeIdentify */
#define SCSI_ENUM_KEY "SYSTEM\\CurrentControlSet\\Enum\\SCSI"

/* Raw-capture flags recorded in SP_DISK_ID.flags (diagnostics only). */
#define SP_DIF_ATA   0x0001u
#define SP_DIF_NVME  0x0002u
#define SP_DIF_NAA   0x0004u
#define SP_DIF_VPD   0x0008u
#define SP_DIF_DERIVED 0x0010u

/* ---- small byte/hex helpers -------------------------------------------- */

static void bytes_to_hex_u(const unsigned char* b, unsigned n, char* out,
                           int upper) {
    static const char lo[] = "0123456789abcdef";
    static const char up[] = "0123456789ABCDEF";
    const char* h = upper ? up : lo;
    unsigned i;
    for (i = 0; i < n; ++i) {
        out[i * 2] = h[b[i] >> 4];
        out[i * 2 + 1] = h[b[i] & 15];
    }
    out[n * 2] = 0;
}

static int hex_nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Collect exactly max*2 hex digits out of a text run.  Separators ('_', '.',
 * '-', spaces) are ignored.  Returns 1 when enough digits were present. */
static int hex_text_to_bytes(const char* s, unsigned char* out, unsigned max) {
    unsigned n = 0;
    int hi = -1;
    if (s && !_strnicmp(s, "eui.", 4)) s += 4;
    for (; *s; ++s) {
        int v;
        if (*s == '_' || *s == '.' || *s == '-' || *s == ' ') continue;
        v = hex_nibble((unsigned char)*s);
        if (v < 0) return 0;
        if (hi < 0) { hi = v; continue; }
        if (n >= max) return 0;
        out[n++] = (unsigned char)((hi << 4) | v);
        hi = -1;
    }
    return hi < 0 && n == max;
}

/* "0000_0000_0000_0000_707C_18B1_FEF5_25A5" (8 groups of four hex digits). */
static void nguid_group_text(const unsigned char* b, char* out, size_t cap) {
    unsigned i;
    size_t p = 0;
    out[0] = 0;
    for (i = 0; i < 16; i += 2) {
        int wr;
        if (i) {
            if (p + 1 >= cap) break;
            out[p++] = '_';
            out[p] = 0;
        }
        wr = _snprintf_s(out + p, cap - p, _TRUNCATE, "%02X%02X", b[i], b[i + 1]);
        if (wr < 0) { out[p] = 0; break; }
        p += (size_t)wr;
    }
}

static void text_trim(char* s) {
    size_t n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == 0x7f)) s[--n] = 0;
}

/* Verify that text is a hex rendering of bin (any case, optional "eui."
 * prefix and separators), so a descriptor string derived from an NGUID can be
 * regenerated from the replacement NGUID instead of being mutated blindly. */
static int text_matches_binary(const char* text, const unsigned char* bin,
                               unsigned n) {
    unsigned char got[32];
    if (!text || !text[0] || n > sizeof got) return 0;
    if (!hex_text_to_bytes(text, got, n)) return 0;
    return memcmp(got, bin, n) == 0;
}

/* Word-swap an ATA IDENTIFY field into ASCII.  The wire form stores the low
 * byte of each 16-bit word first, so the pair order is reversed. */
static void ata_decode(const unsigned char* raw, unsigned len, char* out,
                       size_t cap) {
    unsigned i;
    size_t p = 0;
    out[0] = 0;
    for (i = 0; i + 1 < len && p + 2 < cap; i += 2) {
        char a = (char)raw[i + 1];
        char b = (char)raw[i];
        if (a) out[p++] = a;
        if (b) out[p++] = b;
    }
    out[p] = 0;
    text_trim(out);
}

/* Encode ASCII into the same word-swapped wire form, padding with spaces. */
static void ata_encode(const char* s, unsigned len, unsigned char* out) {
    unsigned i;
    memset(out, ' ', len);
    for (i = 0; i < len && s[i]; ++i) out[i] = (unsigned char)s[i];
    for (i = 0; i + 1 < len; i += 2) {
        unsigned char t = out[i];
        out[i] = out[i + 1];
        out[i + 1] = t;
    }
}

static int all_ff(const unsigned char* p, unsigned n) {
    unsigned i;
    for (i = 0; i < n; ++i) if (p[i] != 0xFF) return 0;
    return 1;
}

static int all_zero(const unsigned char* p, unsigned n) {
    unsigned i;
    for (i = 0; i < n; ++i) if (p[i]) return 0;
    return 1;
}

static int has_text(const unsigned char* p, unsigned n) {
    unsigned i;
    for (i = 0; i < n; ++i)
        if (p[i] && p[i] != ' ' && p[i] != 0xFF) return 1;
    return 0;
}

static void copy_bounded(char* dst, size_t cap, const unsigned char* base,
                         DWORD got, DWORD off) {
    size_t n = 0;
    dst[0] = 0;
    if (!off || off >= got) return;
    while (n + 1 < cap && off + n < got && base[off + n]) {
        dst[n] = (char)base[off + n];
        ++n;
    }
    dst[n] = 0;
}

/* ---- descriptor (StorageDeviceProperty) -------------------------------- */

static int query_descriptor(HANDLE h, SP_DISK_ID* id, int verbose) {
    unsigned char out[4096];
    DWORD got = 0;
    STORAGE_PROPERTY_QUERY q;
    STORAGE_DEVICE_DESCRIPTOR* d = (STORAGE_DEVICE_DESCRIPTOR*)out;

    memset(&q, 0, sizeof q);
    q.PropertyId = (STORAGE_PROPERTY_ID)SP_STORAGE_DEVICE;
    q.QueryType = PropertyStandardQuery;
    memset(out, 0, sizeof out);
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q,
                         out, sizeof out, &got, NULL) || got < 36)
        return 0;
    copy_bounded(id->model, sizeof id->model, out, got, d->ProductIdOffset);
    if (!id->model[0])
        copy_bounded(id->model, sizeof id->model, out, got, d->VendorIdOffset);
    copy_bounded(id->rev, sizeof id->rev, out, got, d->ProductRevisionOffset);
    copy_bounded(id->serial, sizeof id->serial, out, got,
                 d->SerialNumberOffset);
    text_trim(id->model);
    text_trim(id->rev);
    text_trim(id->serial);
    id->bus_type = d->BusType;
    if (verbose >= 2)
        sp_log(SP_LOG_DEBUG, "disk %s: bus=%u model=\"%s\" rev=\"%s\" serial=\"%s\"",
               id->path, id->bus_type, id->model, id->rev, id->serial);
    return id->serial[0] || id->model[0];
}

/* ---- StorageDeviceIdProperty: binary NAA or the "eui.<hex>" name ------- */

static void query_device_id(HANDLE h, SP_DISK_ID* id, int verbose) {
    unsigned char out[4096];
    DWORD got = 0;
    STORAGE_PROPERTY_QUERY q;
    STORAGE_DEVICE_ID_DESCRIPTOR* dd = (STORAGE_DEVICE_ID_DESCRIPTOR*)out;
    unsigned i, off;

    memset(&q, 0, sizeof q);
    q.PropertyId = (STORAGE_PROPERTY_ID)SP_STORAGE_DEVICE_ID;
    q.QueryType = PropertyStandardQuery;
    memset(out, 0, sizeof out);
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q,
                         out, sizeof out, &got, NULL) || got < 12)
        return;
    if (dd->Size > got || dd->NumberOfIdentifiers == 0) return;
    off = 12;
    for (i = 0; i < dd->NumberOfIdentifiers && off + 16 <= dd->Size; ++i) {
        STORAGE_IDENTIFIER* si = (STORAGE_IDENTIFIER*)(out + off);
        const unsigned char* body = out + off + 16;
        unsigned n = si->IdentifierSize;
        if (n > dd->Size - off - 16) break;
        if ((si->CodeSet == StorageIdCodeSetBinary) &&
            (si->Type == StorageIdTypeNAA) && n >= 8 && !id->naa_len) {
            memcpy(id->naa, body, 8);
            id->naa_len = 8;
            id->flags |= SP_DIF_NAA;
            if (verbose >= 2) {
                char hex[17];
                bytes_to_hex_u(id->naa, 8, hex, 1);
                sp_log(SP_LOG_DEBUG, "disk %s: NAA %s", id->path, hex);
            }
        } else if ((si->CodeSet == StorageIdCodeSetUtf8 ||
                    si->CodeSet == StorageIdCodeSetAscii) &&
                   n >= 8 && !id->nguid_len) {
            /* "eui.<32 hex>" is the NGUID in text form. */
            char text[80];
            unsigned k = n < sizeof text - 1 ? n : sizeof text - 1;
            memcpy(text, body, k);
            text[k] = 0;
            if (!_strnicmp(text, "eui.", 4) &&
                hex_text_to_bytes(text, id->nguid, 16)) {
                id->nguid_len = 16;
                if (verbose >= 2)
                    sp_log(SP_LOG_DEBUG, "disk %s: StorageDeviceId %s",
                           id->path, text);
            }
        }
        off += 16 + ((n + 3) & ~3u);
    }
}

/* ---- NVMe Identify via StorageDeviceProtocolSpecificProperty ----------- */
/* The older IOCTL_STORAGE_PROTOCOL_COMMAND request is rejected with
 * ERROR_INVALID_PARAMETER by this storport stack; the property path is what
 * actually answers (verified on both drives). */

static DWORD qp_protocol(HANDLE h, unsigned prop_id, unsigned cns,
                         unsigned nsid, unsigned char* out, DWORD cap) {
    unsigned char in[8 + sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)];
    STORAGE_PROTOCOL_SPECIFIC_DATA* s =
        (STORAGE_PROTOCOL_SPECIFIC_DATA*)(in + 8);
    DWORD got = 0;

    memset(in, 0, sizeof in);
    /* STORAGE_PROPERTY_QUERY header (PropertyId + QueryType), then the
     * protocol-specific request at AdditionalParameters (offset 8). */
    *(unsigned*)(in + 0) = prop_id;
    *(unsigned*)(in + 4) = 0;             /* PropertyStandardQuery */
    s->ProtocolType = SP_PROTO_NVME;
    s->DataType = SP_NVME_IDENTIFY;
    s->ProtocolDataRequestValue = cns;
    s->ProtocolDataRequestSubValue = nsid;
    s->ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
    s->ProtocolDataLength = 4096;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, in, sizeof in,
                         out, cap, &got, NULL))
        return 0;
    return got;
}

static const unsigned char* qp_protocol_data(const unsigned char* out,
                                             DWORD got, DWORD* plen) {
    const STORAGE_PROTOCOL_DATA_DESCRIPTOR* d =
        (const STORAGE_PROTOCOL_DATA_DESCRIPTOR*)out;
    const unsigned char* base = (const unsigned char*)&d->ProtocolSpecificData;
    DWORD off, len;

    if (got < 8 + sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)) return 0;
    off = d->ProtocolSpecificData.ProtocolDataOffset;
    len = d->ProtocolSpecificData.ProtocolDataLength;
    if (off < sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)) return 0;
    if ((DWORD)(8 + off) > got) return 0;
    if (len > got - (8 + off)) len = got - (8 + off);
    if (plen) *plen = len;
    return base + off;
}

static void nvme_read(HANDLE h, SP_DISK_ID* id, int verbose) {
    unsigned char out[8192];
    const unsigned char* p;
    DWORD got, len;
    unsigned tries, nsid;

    /* Identify Controller: bytes 4..23 SN, 24..63 MN, 64..71 FR.  NSID is not
     * used by the controller identify, but this stack accepts either 0 or 1;
     * try both and keep the first payload that carries a serial. */
    for (tries = 0; tries < 2 && !id->nvme_sn_len; ++tries) {
        got = qp_protocol(h, SP_STORAGE_DEVICE_PROTO, 1, tries, out, sizeof out);
        if (!got) continue;
        p = qp_protocol_data(out, got, &len);
        if (!p || len < 72) continue;
        if (!has_text(p + 4, 20) && !has_text(p + 24, 40)) continue;
        memcpy(id->nvme_sn, p + 4, 20);
        memcpy(id->nvme_mn, p + 24, 40);
        memcpy(id->nvme_fr, p + 64, 8);
        id->nvme_sn_len = 20;
        id->nvme_mn_len = 40;
        id->nvme_fr_len = 8;
        id->flags |= SP_DIF_NVME;
        if (verbose >= 2) {
            char sn[24], mn[44], fr[12];
            memcpy(sn, id->nvme_sn, 20); sn[20] = 0;
            memcpy(mn, id->nvme_mn, 40); mn[40] = 0;
            memcpy(fr, id->nvme_fr, 8);  fr[8] = 0;
            sp_log(SP_LOG_DEBUG,
                   "disk %s: NVMe controller SN=\"%s\" MN=\"%s\" FR=\"%s\"",
                   id->path, sn, mn, fr);
        }
    }

    /* Identify Namespace: bytes 104..119 NGUID, 120..127 EUI64.  Keep going
     * until both are known: the StorageDeviceId text already supplied NGUID,
     * but EUI64 exists only in the identify payload. */
    for (nsid = 1; nsid <= 4 && !(id->nguid_len == 16 && id->eui64_len == 8);
         ++nsid) {
        unsigned prop;
        for (prop = 0; prop < 2 &&
                        !(id->nguid_len == 16 && id->eui64_len == 8); ++prop) {
            unsigned pid = prop ? SP_STORAGE_ADAPTER_PROTO : SP_STORAGE_DEVICE_PROTO;
            got = qp_protocol(h, pid, 0, nsid, out, sizeof out);
            if (!got) continue;
            p = qp_protocol_data(out, got, &len);
            if (!p || len < 128) continue;
            if (!id->nguid_len && !all_zero(p + 104, 16)) {
                memcpy(id->nguid, p + 104, 16);
                id->nguid_len = 16;
            }
            if (!id->eui64_len && !all_zero(p + 120, 8) &&
                !all_ff(p + 120, 8)) {
                memcpy(id->eui64, p + 120, 8);
                id->eui64_len = 8;
            }
            if (!id->nguid_len && !id->eui64_len) continue;
            id->flags |= SP_DIF_NVME;
            if (verbose >= 2) {
                char ng[33], eu[17];
                bytes_to_hex_u(id->nguid, 16, ng, 1);
                bytes_to_hex_u(id->eui64, 8, eu, 1);
                sp_log(SP_LOG_DEBUG,
                       "disk %s: NVMe namespace %u NGUID=%s EUI64=%s",
                       id->path, nsid, ng, id->eui64_len ? eu : "(none)");
            }
        }
    }
}

/* ---- ATA IDENTIFY DEVICE ----------------------------------------------- */

static int ata_identify(HANDLE h, SP_DISK_ID* id, int verbose) {
    ATA_PASS_THROUGH_DIRECT a;
    unsigned char buf[512];
    DWORD got = 0;

    memset(&a, 0, sizeof a);
    memset(buf, 0, sizeof buf);
    a.Length = sizeof a;
    a.AtaFlags = ATA_FLAGS_DATA_IN | ATA_FLAGS_DRDY_REQUIRED;
    a.DataTransferLength = sizeof buf;
    a.TimeOutValue = 5;
    a.DataBuffer = buf;
    a.CurrentTaskFile[6] = 0xEC;             /* IDENTIFY DEVICE */
    if (!DeviceIoControl(h, IOCTL_ATA_PASS_THROUGH_DIRECT, &a, sizeof a,
                         &a, sizeof a, &got, NULL))
        return 0;
    if (!has_text(buf + 20, 20) && !has_text(buf + 54, 40)) return 0;
    if (all_ff(buf, sizeof buf)) return 0;
    memcpy(id->ata_serial, buf + 20, 20);
    memcpy(id->ata_fw, buf + 46, 8);
    memcpy(id->ata_model, buf + 54, 40);
    memcpy(id->ata_wwid, buf + 216, 8);
    id->ata_serial_len = 20;
    id->ata_fw_len = 8;
    id->ata_model_len = 40;
    id->ata_wwid_len = 8;
    id->flags |= SP_DIF_ATA;
    if (verbose >= 2) {
        char s[24], f[12], m[44], w[17];
        ata_decode(id->ata_serial, 20, s, sizeof s);
        ata_decode(id->ata_fw, 8, f, sizeof f);
        ata_decode(id->ata_model, 40, m, sizeof m);
        bytes_to_hex_u(id->ata_wwid, 8, w, 1);
        sp_log(SP_LOG_DEBUG,
               "disk %s: ATA serial=\"%s\" fw=\"%s\" model=\"%s\" WWID=%s",
               id->path, s, f, m, w);
    }
    return 1;
}

/* ---- SCSI INQUIRY EVPD 0x80 / 0x83 ------------------------------------- */

static DWORD scsi_inquiry(HANDLE h, unsigned page, unsigned char* buf,
                          DWORD cap) {
    SCSI_PASS_THROUGH_DIRECT s;
    DWORD got = 0;

    memset(&s, 0, sizeof s);
    memset(buf, 0, cap);
    s.Length = sizeof s;
    s.CdbLength = 6;
    s.DataIn = 1;                   /* SCSI_IOCTL_DATA_IN */
    s.DataTransferLength = cap;
    s.TimeOutValue = 5;
    s.DataBuffer = buf;
    s.Cdb[0] = 0x12;                /* INQUIRY */
    s.Cdb[1] = 0x01;                /* EVPD */
    s.Cdb[2] = (UCHAR)page;
    s.Cdb[3] = 0;
    s.Cdb[4] = (UCHAR)(cap > 255 ? 255 : cap);
    if (!DeviceIoControl(h, IOCTL_SCSI_PASS_THROUGH_DIRECT, &s, sizeof s,
                         &s, sizeof s, &got, NULL))
        return 0;
    return got;
}

static void scsi_read_vpd(HANDLE h, SP_DISK_ID* id, int verbose) {
    unsigned char buf[512];
    DWORD got;
    unsigned plen;

    got = scsi_inquiry(h, 0x80, buf, sizeof buf);
    if (got >= 4 && buf[1] == 0x80) {
        plen = ((unsigned)buf[2] << 8) | buf[3];
        if (plen && 4 + plen <= got) {
            unsigned n = plen < sizeof id->scsi_serial - 1
                             ? plen : (unsigned)sizeof id->scsi_serial - 1;
            memcpy(id->scsi_serial, buf + 4, n);
            id->scsi_serial[n] = 0;
            text_trim(id->scsi_serial);
            id->scsi_serial_len = (uint32_t)strlen(id->scsi_serial);
            id->flags |= SP_DIF_VPD;
            if (verbose >= 2)
                sp_log(SP_LOG_DEBUG, "disk %s: VPD 0x80 \"%s\"",
                       id->path, id->scsi_serial);
        }
    }

    got = scsi_inquiry(h, 0x83, buf, sizeof buf);
    if (got >= 4 && buf[1] == 0x83) {
        unsigned pos = 4;
        unsigned end = 4 + (((unsigned)buf[2] << 8) | buf[3]);
        if (end > got) end = got;
        while (pos + 4 <= end) {
            unsigned cs = buf[pos];
            unsigned type = buf[pos + 1];
            unsigned n = ((unsigned)buf[pos + 2] << 8) | buf[pos + 3];
            const unsigned char* body = buf + pos + 4;
            if (pos + 4 + n > end) break;
            if (cs == 1 && type == 3 && n >= 8 && !id->naa_len) {
                memcpy(id->naa, body, 8);
                id->naa_len = 8;
                id->flags |= SP_DIF_NAA | SP_DIF_VPD;
                if (verbose >= 2) {
                    char w[17];
                    bytes_to_hex_u(id->naa, 8, w, 1);
                    sp_log(SP_LOG_DEBUG, "disk %s: VPD 0x83 NAA=%s",
                           id->path, w);
                }
            } else if (cs == 1 && type == 2 && n == 8 && !id->eui64_len) {
                memcpy(id->eui64, body, 8);
                id->eui64_len = 8;
                id->flags |= SP_DIF_VPD;
            } else if ((cs == 3 || cs == 2) && n >= 8 && !id->nguid_len) {
                char text[80];
                unsigned k = n < sizeof text - 1 ? n : sizeof text - 1;
                memcpy(text, body, k);
                text[k] = 0;
                if (!_strnicmp(text, "eui.", 4) &&
                    hex_text_to_bytes(text, id->nguid, 16))
                    id->nguid_len = 16;
                if (verbose >= 2)
                    sp_log(SP_LOG_DEBUG, "disk %s: VPD 0x83 name \"%s\"",
                           id->path, text);
            }
            pos += 4 + n;
        }
    }
}

/* ---- text forms derived from the binary identifiers -------------------- */

static void derive_text_forms(SP_DISK_ID* id) {
    /* If no binary NGUID was read, accept the descriptor's grouped text. */
    if (!id->nguid_len && id->serial[0] &&
        hex_text_to_bytes(id->serial, id->nguid, 16)) {
        id->nguid_len = 16;
        id->flags |= SP_DIF_DERIVED;
    }
    if (!id->naa_len && id->ata_wwid_len) {
        unsigned i;
        for (i = 0; i < 8; i += 2) {
            id->naa[i] = id->ata_wwid[i + 1];
            id->naa[i + 1] = id->ata_wwid[i];
        }
        id->naa_len = 8;
        id->flags |= SP_DIF_DERIVED;
    }
    if (id->nguid_len == 16) {
        bytes_to_hex_u(id->nguid, 16, id->nguid_plain, 1);
        id->nguid_plain_len = 32;
        nguid_group_text(id->nguid, id->nguid_group,
                         sizeof id->nguid_group);
        id->nguid_group_len = (uint32_t)strlen(id->nguid_group);
    }
    if (id->naa_len == 8) {
        bytes_to_hex_u(id->naa, 8, id->wwid_ascii, 1);
        id->wwid_ascii_len = 16;
    }
}

/* ---- one drive: every ring-0 path -------------------------------------- */

static int read_descriptor(int index, SP_DISK_ID* id, int verbose) {
    char path[64];
    HANDLE h;
    int ok;

    memset(id, 0, sizeof *id);
    _snprintf_s(path, sizeof path, _TRUNCATE, "\\\\.\\PhysicalDrive%d", index);
    strcpy_s(id->path, sizeof id->path, path);
    h = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (verbose >= 3)
            sp_log(SP_LOG_DEBUG, "disk %d: open failed (%lu)", index,
                   GetLastError());
        return 0;
    }
    ok = query_descriptor(h, id, verbose);
    CloseHandle(h);
    return ok;
}

/* Full capture.  Access is tried high-to-low so a non-elevated scan still
 * returns the descriptor strings, while apply (elevated) also gets the raw
 * identify/VPD bytes the vectors are built from. */
static int read_identity(int index, SP_DISK_ID* id, int verbose) {
    char path[64];
    HANDLE h = INVALID_HANDLE_VALUE;
    int access = 0;

    memset(id, 0, sizeof *id);
    _snprintf_s(path, sizeof path, _TRUNCATE, "\\\\.\\PhysicalDrive%d", index);
    strcpy_s(id->path, sizeof id->path, path);

    h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    0, NULL);
    if (h != INVALID_HANDLE_VALUE) access = 2;
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) access = 1;
    }
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_EXISTING, 0, NULL);
    }
    if (h == INVALID_HANDLE_VALUE) {
        if (verbose >= 3)
            sp_log(SP_LOG_DEBUG, "disk %d: open failed (%lu)", index,
                   GetLastError());
        return 0;
    }
    if (!query_descriptor(h, id, verbose)) {
        CloseHandle(h);
        return 0;
    }
    if (access) {
        query_device_id(h, id, verbose);
        if (id->bus_type == BusTypeNvme || id->bus_type == BusTypeNvmeof)
            nvme_read(h, id, verbose);
        if (id->bus_type == BusTypeSata || id->bus_type == BusTypeAta ||
            id->bus_type == BusTypeAtapi)
            (void)ata_identify(h, id, verbose);
        scsi_read_vpd(h, id, verbose);
        /* Cross-check: a controller that reports an NVMe namespace over the
         * SCSI translation layer still answers the property path, so try it
         * for any bus when no NGUID is known yet. */
        if (!id->nguid_len) nvme_read(h, id, verbose);
    }
    derive_text_forms(id);
    CloseHandle(h);
    return 1;
}

int sp_disk_scan(SP_CTX* c, int verbose) {
    unsigned i, found = 0, misses = 0;
    c->disk.count = 0;
    c->disk_scan_ok = 0;
    for (i = 0; i < SP_MAX_DISKS && misses < 4; ++i) {
        SP_DISK_ID id;
        if (!read_identity((int)i, &id, verbose)) { ++misses; continue; }
        misses = 0;
        /* Removable USB media is deliberately left alone: it is not part of
         * the machine's fixed hardware identity, it is hot-plugged, and its
         * descriptor is rebuilt by USBSTOR on every attach, so a rewritten
         * serial would not survive and would just add a mismatch. */
        if (id.bus_type == BusTypeUsb && !c->disk_usb) {
            sp_log(SP_LOG_INFO,
                   "disk %s: USB media skipped (real serial kept; --usb to "
                   "include it)", id.path);
            continue;
        }
        c->disk.rule[found].oldid = id;
        c->disk.rule[found].newid = id;
        ++found;
    }
    c->disk.count = found;
    c->disk_scan_ok = found > 0;
    if (verbose && found)
        sp_log(SP_LOG_OK, "disk: %u physical drive(s)", found);
    return (int)found;
}

/* Deterministic bytes for a binary identifier.  sp_id_reset/sp_id32 are the
 * same identity stream the string mutators use, so a re-apply (or a verify
 * after reboot) regenerates the identical replacement. */
static void id_fill_tag(const char* tag, void* buf, size_t n) {
    unsigned char* p = (unsigned char*)buf;
    size_t i;
    sp_id_reset(tag);
    for (i = 0; i < n; i += 4) {
        uint32_t v = sp_id32();
        size_t k = (n - i < 4) ? (n - i) : 4;
        memcpy(p + i, &v, k);
    }
}

static void plain_decode(const unsigned char* p, unsigned n, char* out,
                         size_t cap) {
    unsigned i;
    size_t k = 0;
    out[0] = 0;
    for (i = 0; i < n && k + 1 < cap; ++i)
        if (p[i]) out[k++] = (char)p[i];
    out[k] = 0;
    text_trim(out);
}

/* Render a binary identifier using the exact shape of a sample string: the
 * same separators, the optional "eui." prefix and the same hex case.  The
 * result has the sample's length whenever the sample really encoded that
 * binary, which keeps the replacement a same-length byte run. */
static void render_like(const char* sample, const unsigned char* bin,
                        unsigned n, char* out, size_t cap) {
    char plain[65];
    int upper = 1, have = 0;
    size_t i, slen = strlen(sample);

    for (i = 0; i < slen; ++i) {
        if (i == 0 && !_strnicmp(sample, "eui.", 4)) { i = 3; continue; }
        if (isxdigit((unsigned char)sample[i])) {
            upper = !(sample[i] >= 'a' && sample[i] <= 'f');
            have = 1;
            break;
        }
    }
    if (!have) upper = 1;
    bytes_to_hex_u(bin, n, plain, upper);
    if (n == 16 && sample && strchr(sample, '_')) {
        char group[48];
        nguid_group_text(bin, group, sizeof group);
        if (!upper) {
            for (i = 0; group[i]; ++i)
                if (group[i] >= 'A' && group[i] <= 'F')
                    group[i] = (char)(group[i] + 32);
        }
        strcpy_s(out, cap, group);
    } else if (sample && !_strnicmp(sample, "eui.", 4)) {
        _snprintf_s(out, cap, _TRUNCATE, "%.4s%s", sample, plain);
    } else {
        strcpy_s(out, cap, plain);
    }
    /* Some descriptor serials append a '.' to the grouped NGUID.  Keep it so
     * the replacement is still the same-length run. */
    if (sample && slen && sample[slen - 1] == '.') {
        size_t core = strlen(out);
        if (core + 2 < cap) {
            out[core] = '.';
            out[core + 1] = 0;
        }
    }
}

static int same_len_render(const char* sample, const unsigned char* bin,
                           unsigned n, char* out, size_t cap) {
    size_t want = strlen(sample);
    render_like(sample, bin, n, out, cap);
    return strlen(out) == want;
}

static void make_replacement(const SP_DISK_ID* old, SP_DISK_ID* out) {
    unsigned tries, i;
    char tag[160];

    *out = *old;

    /* Binary identifiers first: every text representation below is rendered
     * from these, so the descriptor, WMI and the pass-through replies all name
     * the same replacement NGUID/NAA instead of unrelated random values. */
    if (old->nguid_len == 16) {
        _snprintf_s(tag, sizeof tag, _TRUNCATE, "!nguid!%s", old->path);
        id_fill_tag(tag, out->nguid, 16);
        out->nguid_len = 16;
        if (all_zero(out->nguid, 16)) out->nguid[15] = 1;
    }
    if (old->eui64_len == 8) {
        _snprintf_s(tag, sizeof tag, _TRUNCATE, "!eui64!%s", old->path);
        id_fill_tag(tag, out->eui64, 8);
        out->eui64_len = 8;
        out->eui64[0] &= 0xFE;          /* keep the IEEE unicast bit clear */
        if (all_zero(out->eui64, 8)) out->eui64[7] = 1;
    }
    if (old->naa_len >= 8) {
        _snprintf_s(tag, sizeof tag, _TRUNCATE, "!naa!%s", old->path);
        id_fill_tag(tag, out->naa, 8);
        /* NAA format is in the top nibble (5 = registered extended); keep it
         * so the identifier still parses as the same class of name. */
        out->naa[0] = (unsigned char)((old->naa[0] & 0xF0) |
                                      (out->naa[0] & 0x0F));
        out->naa_len = 8;
    }

    if (old->model[0]) {
        for (tries = 0; tries < 16; ++tries) {
            sp_mutate_model(old->model, out->model, sizeof out->model);
            if (strcmp(out->model, old->model) != 0) break;
        }
    }
    if (old->rev[0]) {
        for (tries = 0; tries < 16; ++tries) {
            sp_mutate_serial(old->rev, out->rev, sizeof out->rev);
            if (strcmp(out->rev, old->rev) != 0) break;
        }
    }
    if (old->serial[0]) {
        char tmp[64];
        int derived = 0;
        if (old->nguid_len == 16 &&
            text_matches_binary(old->serial, old->nguid, 16) &&
            same_len_render(old->serial, out->nguid, 16, tmp, sizeof tmp)) {
            strcpy_s(out->serial, sizeof out->serial, tmp);
            derived = 1;
        } else if (old->naa_len >= 8 &&
                   text_matches_binary(old->serial, old->naa, 8) &&
                   same_len_render(old->serial, out->naa, 8, tmp, sizeof tmp)) {
            strcpy_s(out->serial, sizeof out->serial, tmp);
            derived = 1;
        }
        if (!derived) {
            for (tries = 0; tries < 16; ++tries) {
                sp_mutate_serial(old->serial, out->serial,
                                 sizeof out->serial);
                if (strcmp(out->serial, old->serial) != 0) break;
            }
        }
    }

    /* NVMe Identify Controller strings: plain ASCII, space padded. */
    if (old->nvme_sn_len) {
        char src[24], ns[24];
        plain_decode(old->nvme_sn, old->nvme_sn_len, src, sizeof src);
        for (tries = 0; tries < 16; ++tries) {
            sp_mutate_serial(src, ns, sizeof ns);
            if (strcmp(ns, src) != 0) break;
        }
        memset(out->nvme_sn, ' ', 20);
        for (i = 0; i < 20 && ns[i]; ++i) out->nvme_sn[i] = (unsigned char)ns[i];
        out->nvme_sn_len = 20;
    }
    if (old->nvme_mn_len) {
        memset(out->nvme_mn, ' ', 40);
        for (i = 0; i < 40 && out->model[i]; ++i)
            out->nvme_mn[i] = (unsigned char)out->model[i];
        out->nvme_mn_len = 40;
    }
    if (old->nvme_fr_len) {
        memset(out->nvme_fr, ' ', 8);
        for (i = 0; i < 8 && out->rev[i]; ++i)
            out->nvme_fr[i] = (unsigned char)out->rev[i];
        out->nvme_fr_len = 8;
    }

    /* ATA IDENTIFY fields: word-swapped, space padded, derived from the same
     * model/rev/serial that the descriptor will return. */
    if (old->ata_serial_len)
        ata_encode(out->serial, old->ata_serial_len, out->ata_serial);
    if (old->ata_fw_len)
        ata_encode(out->rev, old->ata_fw_len, out->ata_fw);
    if (old->ata_model_len)
        ata_encode(out->model, old->ata_model_len, out->ata_model);
    if (old->ata_wwid_len >= 8 && out->naa_len >= 8) {
        for (i = 0; i + 1 < old->ata_wwid_len; i += 2) {
            out->ata_wwid[i] = out->naa[i + 1];
            out->ata_wwid[i + 1] = out->naa[i];
        }
    }

    /* SCSI VPD 0x80 unit serial. */
    if (old->scsi_serial_len) {
        char tmp[96];
        int derived = 0;
        if (old->nguid_len == 16 &&
            text_matches_binary(old->scsi_serial, old->nguid, 16) &&
            same_len_render(old->scsi_serial, out->nguid, 16, tmp,
                            sizeof tmp)) {
            strcpy_s(out->scsi_serial, sizeof out->scsi_serial, tmp);
            derived = 1;
        } else if (old->naa_len >= 8 &&
                   text_matches_binary(old->scsi_serial, old->naa, 8) &&
                   same_len_render(old->scsi_serial, out->naa, 8, tmp,
                                   sizeof tmp)) {
            strcpy_s(out->scsi_serial, sizeof out->scsi_serial, tmp);
            derived = 1;
        } else if (old->serial[0] &&
                   strcmp(old->scsi_serial, old->serial) == 0 &&
                   strlen(out->serial) == old->scsi_serial_len) {
            strcpy_s(out->scsi_serial, sizeof out->scsi_serial, out->serial);
            derived = 1;
        }
        if (!derived) {
            for (tries = 0; tries < 16; ++tries) {
                sp_mutate_serial(old->scsi_serial, out->scsi_serial,
                                 sizeof out->scsi_serial);
                if (strcmp(out->scsi_serial, old->scsi_serial) != 0) break;
            }
        }
        out->scsi_serial_len = (uint32_t)strlen(out->scsi_serial);
    }

    derive_text_forms(out);
}

static const char* find_ci(const char* hay, const char* needle) {
    size_t nlen = strlen(needle);
    if (!nlen) return NULL;
    for (; *hay; ++hay)
        if (_strnicmp(hay, needle, nlen) == 0) return hay;
    return NULL;
}

/* Replace old_model (or, failing that, old_serial) inside one cached PnP
 * string.  The replacement has the same length because both mutators preserve
 * the source length.  Returns 1 when a value was written and journaled. */
static int patch_cached_string(sp_journal* j, const char* ipath,
                               const char* name, const SP_DISK_ID* oldid,
                               const SP_DISK_ID* newid) {
    char cur[512], neu[512];
    const char* pos;
    unsigned char* oldraw = NULL;
    DWORD oldtype = 0, oldlen = 0, type;
    int had;

    if (!sp_reg_get_str(ipath, name, cur, sizeof cur)) return 0;
    strcpy_s(neu, sizeof neu, cur);

    pos = oldid->model[0] ? find_ci(neu, oldid->model) : NULL;
    if (pos && newid->model[0] && strlen(oldid->model) == strlen(newid->model)) {
        memcpy((char*)pos, newid->model, strlen(oldid->model));
    } else {
        pos = oldid->serial[0] ? find_ci(neu, oldid->serial) : NULL;
        if (!pos || !newid->serial[0] ||
            strlen(oldid->serial) != strlen(newid->serial))
            return 0;
        memcpy((char*)pos, newid->serial, strlen(oldid->serial));
    }
    if (strcmp(cur, neu) == 0) return 0;

    had = sp_reg_get(ipath, name, &oldtype, &oldraw, &oldlen);
    type = (had && oldtype == REG_EXPAND_SZ) ? REG_EXPAND_SZ : REG_SZ;
    if (!sp_reg_set(ipath, name, type, neu, (DWORD)strlen(neu) + 1)) {
        free(oldraw);
        return 0;
    }
    sp_journal_reg(j, ipath, name, type, oldraw, oldlen, !had, neu,
                   (DWORD)strlen(neu) + 1);
    free(oldraw);
    return 1;
}

/* Win32_DiskDrive.Model and the SetupAPI friendly name come from the PnP
 * cache, not from the storage descriptor.  Patch every Enum\SCSI instance that
 * caches the old model (and any cached description that embeds the serial).
 * The instance *key name* is generated by the port driver and is not changed;
 * the values are what WMI and SetupAPI show. */
static int patch_pnp_names(sp_journal* j, const SP_DISK_ID* oldid,
                           const SP_DISK_ID* newid) {
    static const char* names[] = { "FriendlyName", "DeviceDesc", "Model" };
    char** vendors = NULL;
    unsigned vc = 0, vi, hits = 0;
    if ((!oldid->model[0] && !oldid->serial[0]) ||
        (strcmp(oldid->model, newid->model) == 0 &&
         strcmp(oldid->serial, newid->serial) == 0))
        return 0;
    if (!sp_reg_enum_subkeys(SCSI_ENUM_KEY, &vendors, &vc)) return 0;
    for (vi = 0; vi < vc; ++vi) {
        char vpath[512];
        char** inst = NULL;
        unsigned ic = 0, ii;
        _snprintf_s(vpath, sizeof vpath, _TRUNCATE, "%s\\%s",
                    SCSI_ENUM_KEY, vendors[vi]);
        if (!sp_reg_enum_subkeys(vpath, &inst, &ic)) continue;
        for (ii = 0; ii < ic; ++ii) {
            char ipath[768];
            unsigned ni;
            _snprintf_s(ipath, sizeof ipath, _TRUNCATE, "%s\\%s",
                        vpath, inst[ii]);
            for (ni = 0; ni < sizeof names / sizeof names[0]; ++ni)
                hits += (unsigned)patch_cached_string(j, ipath, names[ni],
                                                      oldid, newid);
        }
        sp_reg_free_list(inst, ic);
    }
    sp_reg_free_list(vendors, vc);
    return (int)hits;
}

/* ---- HARDWARE\DEVICEMAP\Scsi (volatile inquiry mirror) ------------------ */
/* The port driver writes the inquiry result here at enumeration: the serial
 * verbatim in SerialNumber, the model/revision in Identifier and InquiryData,
 * and the serial-derived ASCII designator (NVMe EUI) in DeviceIdentifierPage.
 * None of these follow the IOCTL hook, so an anti-cheat could read the real
 * serial out of the registry even while every descriptor reply is rewritten.
 * The values are same-length in-place edits and are journaled with the disk
 * vector; the hive is volatile, so a reboot also drops them. */
#define DEVMAP_KEY "HARDWARE\\DEVICEMAP\\Scsi"

static int ascii_alnum_form(const char* src, char* out, size_t cap) {
    size_t i, o = 0;
    for (i = 0; src[i]; ++i) {
        char c = src[i];
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z')) {
            if (o + 1 >= cap) return 0;
            out[o++] = c;
        }
    }
    out[o] = 0;
    return o > 0;
}

/* Exact same-length replacement over a binary value.  Registry strings keep
 * their trailing NUL/padding, so the caller bounds len to the string body. */
static int bin_replace(unsigned char* b, DWORD len, const char* oldt,
                       const char* newt) {
    size_t n = strlen(oldt), m = strlen(newt);
    DWORD i;
    int hits = 0;
    if (!n || n != m || len < n) return 0;
    for (i = 0; i + n <= len; ++i) {
        if (memcmp(b + i, oldt, n) == 0) {
            memcpy(b + i, newt, n);
            ++hits;
            i += (DWORD)n - 1;
        }
    }
    return hits;
}

/* Number of leading bytes of tok that the fixed-width segment starts with.
 * SCSI product/revision fields are NUL- or space-padded, so a shortened value
 * still matches its full string prefix. */
static size_t seg_prefix(const unsigned char* seg, size_t seglen,
                         const char* tok) {
    size_t i, n = strlen(tok);
    if (!n) return 0;
    for (i = 0; i < n && i < seglen; ++i) {
        if (seg[i] == 0 || seg[i] != (unsigned char)tok[i]) break;
    }
    return i;
}

static int seg_put(unsigned char* seg, size_t seglen, const char* oldtok,
                   const char* newtok) {
    size_t m = seg_prefix(seg, seglen, oldtok), n = strlen(newtok);
    if (m < 4 || n < m) return 0;
    memcpy(seg, newtok, m);
    return 1;
}

typedef int (*VAL_EDIT)(unsigned char* b, DWORD len, const SP_DISK_ID* oldid,
                        const SP_DISK_ID* newid);

static int edit_serial(unsigned char* b, DWORD len, const SP_DISK_ID* oldid,
                       const SP_DISK_ID* newid) {
    if (len < 2) return 0;
    return bin_replace(b, len - 1, oldid->serial, newid->serial);
}
static int edit_identifier(unsigned char* b, DWORD len,
                           const SP_DISK_ID* oldid, const SP_DISK_ID* newid) {
    int changed = 0;
    if (len < 28) return 0;
    changed |= seg_put(b + 8, 16, oldid->model, newid->model);
    changed |= seg_put(b + 24, 4, oldid->rev, newid->rev);
    return changed;
}
static int edit_inquiry(unsigned char* b, DWORD len, const SP_DISK_ID* oldid,
                        const SP_DISK_ID* newid) {
    int changed = 0;
    if (len < 36) return 0;
    changed |= seg_put(b + 16, 16, oldid->model, newid->model);
    changed |= seg_put(b + 32, 4, oldid->rev, newid->rev);
    return changed;
}
static int edit_devid(unsigned char* b, DWORD len, const SP_DISK_ID* oldid,
                      const SP_DISK_ID* newid) {
    char oa[64], na[64];
    int changed = 0;
    if (len <= 8) return 0;
    changed += bin_replace(b + 8, len - 8, oldid->serial, newid->serial);
    if (ascii_alnum_form(oldid->serial, oa, sizeof oa) &&
        ascii_alnum_form(newid->serial, na, sizeof na) &&
        strlen(oa) == strlen(na))
        changed += bin_replace(b + 8, len - 8, oa, na);
    return changed;
}

static int devicemap_value(sp_journal* j, const char* path, const char* name,
                           DWORD want, VAL_EDIT edit,
                           const SP_DISK_ID* oldid, const SP_DISK_ID* newid) {
    DWORD type = 0, len = 0;
    unsigned char* raw = NULL;
    unsigned char* neu;
    if (!sp_reg_get(path, name, &type, &raw, &len)) return 0;
    if (type != want || !len) { free(raw); return 0; }
    neu = malloc(len);
    if (!neu) { free(raw); return 0; }
    memcpy(neu, raw, len);
    if (!edit(neu, len, oldid, newid) || memcmp(neu, raw, len) == 0) {
        free(neu); free(raw);
        return 0;
    }
    if (!sp_reg_set(path, name, type, neu, len)) {
        free(neu); free(raw);
        return 0;
    }
    /* j == NULL is the post-rescan repair: the original journal records
     * already hold the bytes restore needs, so writing them again must not
     * add duplicate records. */
    if (j) sp_journal_reg(j, path, name, type, raw, len, 0, neu, len);
    free(neu); free(raw);
    return 1;
}

static int patch_lun_key(sp_journal* j, const char* path,
                         const SP_DISK_ID* oldid, const SP_DISK_ID* newid) {
    int hits = 0;
    hits += devicemap_value(j, path, "SerialNumber", REG_SZ, edit_serial,
                            oldid, newid);
    hits += devicemap_value(j, path, "Identifier", REG_SZ, edit_identifier,
                            oldid, newid);
    hits += devicemap_value(j, path, "InquiryData", REG_BINARY, edit_inquiry,
                            oldid, newid);
    hits += devicemap_value(j, path, "DeviceIdentifierPage", REG_BINARY,
                            edit_devid, oldid, newid);
    return hits;
}

typedef int (*LUN_FN)(void* ctx, const char* path);

typedef struct {
    sp_journal* j;
    const SP_DISK_ID* oldid;
    const SP_DISK_ID* newid;
} LUN_PATCH;

static int devicemap_luns(const char* path, int depth, LUN_FN fn, void* ctx) {
    char** names = NULL;
    unsigned count = 0, i;
    int calls = 0;
    if (depth > 3 || !sp_reg_enum_subkeys(path, &names, &count)) return 0;
    for (i = 0; i < count; ++i) {
        char next[512];
        if (_snprintf_s(next, sizeof next, _TRUNCATE, "%s\\%s", path,
                        names[i]) <= 0)
            continue;
        if (_strnicmp(names[i], "Logical Unit Id", 15) == 0)
            calls += fn(ctx, next);
        else
            calls += devicemap_luns(next, depth + 1, fn, ctx);
    }
    sp_reg_free_list(names, count);
    return calls;
}

static int patch_lun_ctx(void* ctx, const char* path) {
    LUN_PATCH* p = (LUN_PATCH*)ctx;
    return patch_lun_key(p->j, path, p->oldid, p->newid);
}

static int patch_devicemap(sp_journal* j, const SP_DISK_ID* oldid,
                           const SP_DISK_ID* newid) {
    LUN_PATCH p;
    p.j = j;
    p.oldid = oldid;
    p.newid = newid;
    return devicemap_luns(DEVMAP_KEY, 0, patch_lun_ctx, &p);
}

/* Diagnostic provenance tags for SP_VEC.tag. */
#define VT_STR   1u
#define VT_ATA   2u
#define VT_NVME  3u
#define VT_NGUID 4u
#define VT_EUI64 5u
#define VT_NAA   6u
#define VT_SCSI  7u
#define VT_TEXT  8u

static void rule_add_vec(SP_RULE* r, const void* oldb, const void* newb,
                         uint32_t len, uint32_t tag) {
    unsigned i;
    if (!oldb || !newb || len < 2 || len > SP_VEC_BYTES) return;
    if (r->vec_count >= SP_VEC_MAX) return;
    if (memcmp(oldb, newb, len) == 0) return;
    for (i = 0; i < r->vec_count; ++i)
        if (r->vec[i].len == len && memcmp(r->vec[i].old, oldb, len) == 0)
            return;             /* first mapping for a run wins */
    r->vec[r->vec_count].len = len;
    r->vec[r->vec_count].tag = tag;
    memcpy(r->vec[r->vec_count].old, oldb, len);
    memcpy(r->vec[r->vec_count].newb, newb, len);
    ++r->vec_count;
}

static unsigned disk_make_rules(SP_RULE* out, unsigned cap,
                                const SP_DISK_ID* oldid, const SP_DISK_ID* newid,
                                unsigned count) {
    unsigned i, n = 0;
    for (i = 0; i < count && n < cap; ++i) {
        SP_RULE* r = &out[n];
        const SP_DISK_ID* o = &oldid[i];
        const SP_DISK_ID* w = &newid[i];
        size_t sl = strlen(o->serial);
        size_t ml = strlen(o->model);
        size_t rl = strlen(o->rev);
        char ob[64], nb[64];

        if (sl != strlen(w->serial) || ml != strlen(w->model) ||
            rl != strlen(w->rev))
            continue;
        if (sl >= sizeof r->old_serial || ml >= sizeof r->old_model ||
            rl >= sizeof r->old_rev)
            continue;
        memset(r, 0, sizeof *r);
        r->index = i;
        r->flags = o->flags;
        r->serial_len = (uint32_t)sl;
        r->model_len = (uint32_t)ml;
        r->rev_len = (uint32_t)rl;
        memcpy(r->old_serial, o->serial, sl);
        memcpy(r->new_serial, w->serial, sl);
        memcpy(r->old_model, o->model, ml);
        memcpy(r->new_model, w->model, ml);
        memcpy(r->old_rev, o->rev, rl);
        memcpy(r->new_rev, w->rev, rl);

        /* ATA IDENTIFY raw words (serial / firmware / model / WWID). */
        if (o->ata_serial_len && o->ata_serial_len == w->ata_serial_len)
            rule_add_vec(r, o->ata_serial, w->ata_serial, o->ata_serial_len,
                         VT_ATA);
        if (o->ata_fw_len && o->ata_fw_len == w->ata_fw_len)
            rule_add_vec(r, o->ata_fw, w->ata_fw, o->ata_fw_len, VT_ATA);
        if (o->ata_model_len && o->ata_model_len == w->ata_model_len)
            rule_add_vec(r, o->ata_model, w->ata_model, o->ata_model_len,
                         VT_ATA);
        if (o->ata_wwid_len && o->ata_wwid_len == w->ata_wwid_len)
            rule_add_vec(r, o->ata_wwid, w->ata_wwid, o->ata_wwid_len, VT_ATA);

        /* NVMe Identify Controller strings. */
        if (o->nvme_sn_len && o->nvme_sn_len == w->nvme_sn_len)
            rule_add_vec(r, o->nvme_sn, w->nvme_sn, o->nvme_sn_len, VT_NVME);
        if (o->nvme_mn_len && o->nvme_mn_len == w->nvme_mn_len)
            rule_add_vec(r, o->nvme_mn, w->nvme_mn, o->nvme_mn_len, VT_NVME);
        if (o->nvme_fr_len && o->nvme_fr_len == w->nvme_fr_len)
            rule_add_vec(r, o->nvme_fr, w->nvme_fr, o->nvme_fr_len, VT_NVME);

        /* Binary namespace identifiers. */
        if (o->nguid_len == 16 && w->nguid_len == 16)
            rule_add_vec(r, o->nguid, w->nguid, 16, VT_NGUID);
        if (o->eui64_len == 8 && w->eui64_len == 8)
            rule_add_vec(r, o->eui64, w->eui64, 8, VT_EUI64);
        if (o->naa_len >= 8 && w->naa_len >= 8)
            rule_add_vec(r, o->naa, w->naa, 8, VT_NAA);

        /* SCSI VPD 0x80 unit serial. */
        if (o->scsi_serial_len && o->scsi_serial_len == w->scsi_serial_len)
            rule_add_vec(r, o->scsi_serial, w->scsi_serial,
                         o->scsi_serial_len, VT_SCSI);

        /* Every text form the storage stack derives from NGUID / NAA.  Both
         * hex cases are emitted because the descriptor (upper) and WMI's
         * UniqueId (lower on some builds) differ. */
        if (o->nguid_len == 16 && w->nguid_len == 16) {
            bytes_to_hex_u(o->nguid, 16, ob, 1);
            bytes_to_hex_u(w->nguid, 16, nb, 1);
            rule_add_vec(r, ob, nb, 32, VT_TEXT);
            bytes_to_hex_u(o->nguid, 16, ob, 0);
            bytes_to_hex_u(w->nguid, 16, nb, 0);
            rule_add_vec(r, ob, nb, 32, VT_TEXT);
            nguid_group_text(o->nguid, ob, sizeof ob);
            nguid_group_text(w->nguid, nb, sizeof nb);
            rule_add_vec(r, ob, nb, (uint32_t)strlen(ob), VT_TEXT);
            {
                unsigned k;
                for (k = 0; ob[k]; ++k)
                    if (ob[k] >= 'A' && ob[k] <= 'F') ob[k] = (char)(ob[k] + 32);
                for (k = 0; nb[k]; ++k)
                    if (nb[k] >= 'A' && nb[k] <= 'F') nb[k] = (char)(nb[k] + 32);
            }
            rule_add_vec(r, ob, nb, (uint32_t)strlen(ob), VT_TEXT);
            bytes_to_hex_u(o->nguid, 16, ob, 1);
            bytes_to_hex_u(w->nguid, 16, nb, 1);
            memmove(ob + 4, ob, 33);
            memcpy(ob, "eui.", 4);
            memmove(nb + 4, nb, 33);
            memcpy(nb, "eui.", 4);
            rule_add_vec(r, ob, nb, 36, VT_TEXT);
            {
                unsigned k;
                for (k = 4; ob[k]; ++k)
                    if (ob[k] >= 'A' && ob[k] <= 'F') ob[k] = (char)(ob[k] + 32);
                for (k = 4; nb[k]; ++k)
                    if (nb[k] >= 'A' && nb[k] <= 'F') nb[k] = (char)(nb[k] + 32);
            }
            rule_add_vec(r, ob, nb, 36, VT_TEXT);
        }
        if (o->naa_len >= 8 && w->naa_len >= 8) {
            bytes_to_hex_u(o->naa, 8, ob, 1);
            bytes_to_hex_u(w->naa, 8, nb, 1);
            rule_add_vec(r, ob, nb, 16, VT_TEXT);
            bytes_to_hex_u(o->naa, 8, ob, 0);
            bytes_to_hex_u(w->naa, 8, nb, 0);
            rule_add_vec(r, ob, nb, 16, VT_TEXT);
        }
        ++n;
    }
    return n;
}

/* Arm or disarm the kernel IOCTL_STORAGE_QUERY_PROPERTY hook.  The wire rule
 * carries the same-length original and replacement runs; the driver rewrites a
 * reply only when the original bytes are still present, so the call is
 * idempotent.  Returns 1 when the channel accepted the request. */
static int disk_kernel_apply(SP_CTX* c, int enable) {
    SP_RULE rules[SP_MAX_DISKS];
    SP_DISK_HDR hdr;
    SP_REP rep;
    unsigned n = 0;

    /* --no-hook loads the image but leaves the descriptor hook disarmed, so the
     * pool sweep (OP_DISK_RAM) can be exercised on its own.  The caller treats
     * this as success: the registry/PnP pass still runs. */
    if (enable && c->no_hook) {
        sp_log(SP_LOG_INFO,
               "disk: --no-hook - IOCTL descriptor hook stays disarmed");
        return 1;
    }

    if (!sp_driver_ready()) {
        sp_log(SP_LOG_WARN,
               "disk: kernel channel not answering - falling back to registry-only");
        return 0;
    }
    memset(&hdr, 0, sizeof hdr);
    memset(rules, 0, sizeof rules);

    if (enable) {
        if (!c->disk_scan_ok && !sp_disk_scan(c, c->verbose)) return 0;
        n = 0;
        {
            unsigned i;
            for (i = 0; i < c->disk.count && n < SP_MAX_DISKS; ++i) {
                unsigned one = disk_make_rules(&rules[n], 1,
                                               &c->disk.rule[i].oldid,
                                               &c->disk.rule[i].newid, 1);
                if (!one)
                    sp_log(SP_LOG_WARN,
                           "disk %u: identity too long for the kernel rule", i);
                n += one;
            }
        }
        if (!n) {
            sp_log(SP_LOG_ERR, "disk: kernel mode has no usable drive rule");
            return 0;
        }
    }

    if (!sp_chan_disk(&hdr, rules, n, enable, &rep, 5000) || rep.status < 0) {
        sp_log(SP_LOG_ERR,
               "disk: kernel %s failed (status 0x%08x, stage 0x%02x)",
               enable ? "arm" : "disarm", (unsigned)rep.status, rep.stage);
        return 0;
    }
    sp_log(enable ? SP_LOG_OK : SP_LOG_INFO,
           "disk: kernel hook %s (%u rule(s), hits=%llu)",
           enable ? "armed" : "disarmed", n, (unsigned long long)rep.hits);
    return 1;
}

/* Patch the cached copies in pool memory (classpnp descriptor, storport unit
 * extension, NVMe identify data, big-pool buffers).  Returns 1 on success; the
 * driver reports how many runs it actually replaced. */
static int disk_ram_apply(SP_CTX* c) {
    SP_RULE rules[SP_MAX_DISKS];
    SP_REP rep;
    unsigned n = 0, i;
    if (!sp_driver_ready()) return 0;
    for (i = 0; i < c->disk.count && n < SP_MAX_DISKS; ++i)
        n += disk_make_rules(&rules[n], 1, &c->disk.rule[i].oldid,
                             &c->disk.rule[i].newid, 1);
    if (!n) return 0;
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_disk_ram(rules, n, &rep, 180000) || rep.status < 0) {
        sp_log(SP_LOG_WARN,
               "disk: cached-identity patch failed (status 0x%08x, stage 0x%02x)",
               (unsigned)rep.status, rep.stage);
        return 0;
    }
    if (!rep.hits)
        sp_log(SP_LOG_WARN,
               "disk: cached-identity sweep replaced nothing (%llu range(s), "
               "%llu bytes); the descriptor may revert to the real serial after "
               "park", (unsigned long long)rep.blocks,
               (unsigned long long)rep.physical);
    else
        sp_log(SP_LOG_OK,
               "disk: cached identity patched in kernel RAM (%llu run(s), %llu "
               "range(s), %llu bytes)", (unsigned long long)rep.hits,
               (unsigned long long)rep.blocks,
               (unsigned long long)rep.physical);
    if (rep.done)
        sp_log(SP_LOG_INFO,
               "disk: %u cached run(s) written through read-only pool pages",
               (unsigned)rep.done);
    if (rep.reserved)
        sp_log(SP_LOG_INFO,
               "disk: %u cached run(s) left untouched (read-only page or "
               "unverified pool owner)", (unsigned)rep.reserved);
    return rep.hits ? 1 : 0;
}

/* Reverse the pool-memory patch before the journal is reverted.  The journal
 * blob still holds the real (oldid) and fake (newid) pairs; the replacement is
 * sent as newid -> oldid so the storage stack's cached copies name the real
 * drive again.  A wrong-direction pass would be a no-op, not corruption: the
 * sweep only rewrites runs that still contain the source token. */
static int disk_ram_revert(void) {
    sp_journal* j;
    SP_RULE rules[SP_MAX_DISKS];
    SP_REP rep;
    unsigned kind, n = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;

    if (!sp_driver_ready()) return 0;
    j = sp_journal_open(JV_DISK);
    if (!j) return 0;
    while (n < SP_MAX_DISKS &&
           sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID oldid, newid;
        unsigned got;
        if (kind != SP_JK_BLOB || oldlen != sizeof oldid ||
            newlen != sizeof newid)
            continue;
        memcpy(&oldid, oldv, sizeof oldid);
        memcpy(&newid, newv, sizeof newid);
        got = disk_make_rules(&rules[n], SP_MAX_DISKS - n, &newid, &oldid, 1);
        if (!got)
            sp_log(SP_LOG_WARN,
                   "disk: cached-identity reverse skipped for \"%s\"",
                   oldid.model);
        n += got;
    }
    sp_journal_close(j);
    if (!n) return 0;

    memset(&rep, 0, sizeof rep);
    if (!sp_chan_disk_ram(rules, n, &rep, 180000) || rep.status < 0) {
        sp_log(SP_LOG_WARN,
               "disk: cached-identity reverse failed (status 0x%08x, stage "
               "0x%02x); a reboot clears it", (unsigned)rep.status, rep.stage);
        return 0;
    }
    sp_log(SP_LOG_OK,
           "disk: cached identity restored in kernel RAM (%llu run(s), %llu "
           "range(s))", (unsigned long long)rep.hits,
           (unsigned long long)rep.blocks);
    return 1;
}

/* Public wrapper for the cache sweep, so the CLI can repeat it after the first
 * WMI query has made the storage stack allocate the adapter-serial copy.  The
 * pairs come from the journal, not from the live machine: the live identity is
 * already the replacement, and the sweep needs old -> new. */
int sp_disk_ram_refresh(SP_CTX* c) {
    sp_journal* j;
    static SP_RULE rules[SP_MAX_DISKS];
    SP_REP rep;
    unsigned kind, n = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;
    if (!sp_driver_ready()) {
        sp_log(SP_LOG_WARN, "ram: kernel image not loaded - nothing to patch");
        return 0;
    }
    j = sp_journal_open(JV_DISK);
    if (!j) {
        sp_log(SP_LOG_WARN, "ram: no disk journal - run apply first");
        return 0;
    }
    memset(rules, 0, sizeof rules);
    while (n < SP_MAX_DISKS &&
           sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID o, w;
        if (kind != SP_JK_BLOB || oldlen != sizeof o || newlen != sizeof w)
            continue;
        memcpy(&o, oldv, sizeof o);
        memcpy(&w, newv, sizeof w);
        n += disk_make_rules(&rules[n], SP_MAX_DISKS - n, &o, &w, 1);
    }
    sp_journal_close(j);
    if (!n) {
        sp_log(SP_LOG_WARN, "ram: journal holds no usable disk rule");
        return 0;
    }
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_disk_ram(rules, n, &rep, 180000) || rep.status < 0) {
        sp_log(SP_LOG_WARN,
               "ram: cached-identity sweep failed (status 0x%08x, stage 0x%02x)",
               (unsigned)rep.status, rep.stage);
        return 0;
    }
    sp_log(rep.hits ? SP_LOG_OK : SP_LOG_WARN,
           "ram: cached identity %s (%llu run(s), %llu range(s))",
           rep.hits ? "patched again" : "found nothing to replace",
           (unsigned long long)rep.hits, (unsigned long long)rep.blocks);
    return rep.hits ? 1 : 0;
}

int sp_disk_apply(SP_CTX* c, int restore) {
    sp_journal* j;
    unsigned i, reg_hits = 0, dm_hits = 0;

    if (restore) {
        unsigned drift = 0;
        int n;

        /* The physical descriptor hook is independent of the journal: disarm
         * it first so the real serial is visible again even on a machine whose
         * journal was lost.  The pool-memory patch is reversed while the
         * journal still holds the pairs. */
        if (sp_driver_ready()) (void)disk_kernel_apply(c, 0);
        (void)disk_ram_revert();

        n = sp_journal_revert(JV_DISK, c->force, &drift);
        if (n == -1) {
            sp_log(SP_LOG_WARN, "disk: no journal to restore");
            return 0;
        }
        if (n == -2) {
            sp_log(SP_LOG_ERR, "disk: one or more restore writes failed; journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "disk: %u registry value(s) drifted; journal kept", drift);
            return 0;
        }
        sp_journal_remove(JV_DISK);
        sp_log(SP_LOG_OK, "disk: restored %d registry value(s), drift=%u", n, drift);
        /* The provider cache still holds whatever the hook was serving while it
         * was armed.  Rediscover now that the real descriptors are back. */
        if (sp_storage_discover())
            sp_log(SP_LOG_OK, "disk: storage cache refreshed; Get-PhysicalDisk is real again");
        else
            sp_log(SP_LOG_INFO, "disk: storage cache refresh skipped");
        return 1;
    }

    /* A resident instance from an earlier run would answer the capture with
     * its own replacement, which would then be treated as the real identity.
     * Disarm it first and re-read the hardware. */
    if (c->kernel && sp_driver_ready()) (void)disk_kernel_apply(c, 0);
    if (!sp_disk_scan(c, c->verbose)) {
        sp_log(SP_LOG_ERR, "disk: no physical drives");
        return 0;
    }

    if (c->dry_run) {
        for (i = 0; i < c->disk.count; ++i) {
            SP_DISK_ID newid;
            make_replacement(&c->disk.rule[i].oldid, &newid);
            /* PnP runs after disk and reuses this plan even in a dry run; a
             * local copy alone would make the PnP dry run compare the model
             * with itself and report "no match". */
            c->disk.rule[i].newid = newid;
            sp_log(SP_LOG_INFO,
                   "disk %u: model \"%s\" -> \"%s\" (%s)",
                   i, c->disk.rule[i].oldid.model, newid.model,
                   !c->kernel ? "PnP cache; IOCTL serial stays real"
                   : c->no_hook ? "PnP cache; IOCTL hook disarmed (--no-hook)"
                   : "kernel IOCTL hook + PnP cache");
            if (sp_reg_key_exists(DEVMAP_KEY))
                sp_log(SP_LOG_INFO,
                       "disk %u: DEVICEMAP inquiry mirror would also be "
                       "rewritten (serial/model/revision)", i);
        }
        return 1;
    }

    /* Kernel mode: compute the replacement identity once and hand that exact
     * value to both the descriptor hook and the registry cache.  make_replacement
     * is randomised, so recomputing it per consumer would leave the IOCTL reply
     * and the PnP cache showing different strings. */
    if (c->kernel) {
        for (i = 0; i < c->disk.count; ++i)
            make_replacement(&c->disk.rule[i].oldid, &c->disk.rule[i].newid);
        if (!disk_kernel_apply(c, 1)) {
            sp_log(SP_LOG_ERR,
                   "disk: kernel mode requested but the descriptor hook did not arm");
            return 0;
        }
    }

    j = sp_journal_begin(JV_DISK);
    if (!j) { sp_log(SP_LOG_ERR, "disk: journal alloc failed"); return 0; }

    for (i = 0; i < c->disk.count; ++i) {
        SP_DISK_ID oldid = c->disk.rule[i].oldid;
        SP_DISK_ID newid;
        int hits;
        if (c->kernel) newid = c->disk.rule[i].newid;
        else make_replacement(&oldid, &newid);
        c->disk.rule[i].newid = newid;

        hits = patch_pnp_names(j, &oldid, &newid);
        if (hits) {
            reg_hits += (unsigned)hits;
            sp_log(SP_LOG_OK,
                   "disk %u: %d PnP value(s) changed, model \"%s\" -> \"%s\"",
                   i, hits, oldid.model, newid.model);
        } else {
            sp_log(SP_LOG_WARN,
                   "disk %u: no PnP cache value matched \"%s\"; model and serial "
                   "remain real", i, oldid.model);
        }

        /* HARDWARE\DEVICEMAP\Scsi is a separate, plaintext copy written by the
         * port driver.  It is patched for every disk vector, including the
         * registry-only mode, because no IOCTL hook reaches it either way. */
        {
            int dm = patch_devicemap(j, &oldid, &newid);
            if (dm) {
                dm_hits += (unsigned)dm;
                sp_log(SP_LOG_OK,
                       "disk %u: %d DEVICEMAP value(s) changed (SerialNumber/"
                       "Identifier/InquiryData)", i, dm);
            } else if (sp_reg_key_exists(DEVMAP_KEY)) {
                sp_log(SP_LOG_WARN,
                       "disk %u: DEVICEMAP did not match \"%s\"; the inquiry "
                       "mirror keeps the real serial", i, oldid.model);
            }
        }

        /* The blob records the serial plan; restore uses it for reporting. */
        sp_journal_blob(j, oldid.path[0] ? oldid.path : "disk",
                        &oldid, sizeof oldid, &newid, sizeof newid);
        sp_log(SP_LOG_INFO,
               "disk %u: serial \"%s\" -> \"%s\" (%s)",
               i, oldid.serial, newid.serial,
               c->kernel ? "kernel IOCTL hook" : "IOCTL unchanged");
    }

    if (!sp_journal_commit(j)) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "disk: journal write failed");
        return 0;
    }

    /* The Storage WMI provider answers MSFT_PhysicalDisk from its own cache and
     * never issues an identity IOCTL for it, so it kept reporting the real
     * model/serial even while every descriptor reply was already rewritten.
     * Rediscover once the hook is in place.  This call performs a bus rescan:
     * the port driver re-registers the LUN asynchronously, re-reads the real
     * inquiry and overwrites both its cached copy in pool and
     * HARDWARE\DEVICEMAP\Scsi.  The pool sweep therefore has to run AFTER the
     * rescan, not before - a sweep that finishes first patches buffers the
     * rescan is about to replace, and the identity disappears at park.  Done
     * with --no-hook: the cache would just re-read the untouched hardware. */
    if (c->kernel && !c->no_hook) {
        unsigned fix = 0, stable = 0, k;
        if (sp_storage_discover())
            sp_log(SP_LOG_OK,
                   "disk: storage cache refreshed; Get-PhysicalDisk now reads "
                   "the hook");
        else
            sp_log(SP_LOG_WARN,
                   "disk: storage cache refresh failed; Get-PhysicalDisk may "
                   "keep the cached identity");
        /* Wait for the rescan to finish.  DEVICEMAP is the canary: the port
         * driver writes it at the same time it replaces the cached inquiry.
         * Re-apply the journal pairs until the registry stays clean for four
         * consecutive ticks, then sweep the buffers the rescan left behind.
         * The original records still carry the bytes restore needs, so this
         * repair does not journal. */
        for (k = 0; k < 20 && stable < 4; ++k) {
            unsigned hit = (unsigned)sp_disk_devicemap_repair();
            fix += hit;
            stable = hit ? 0 : stable + 1;
            Sleep(250);
        }
        if (fix)
            sp_log(SP_LOG_INFO,
                   "disk: DEVICEMAP re-patched after the storage rescan (%u "
                   "write(s))", fix);
    }

    /* The registry copy and the rescan window are settled; rewrite the copies
     * that live in the storage stack's pool memory.  Park unloads this image
     * later, so the hook cannot be the thing that keeps the identity
     * consistent.  --no-ram leaves the pool alone so the hook and the sweep can
     * be tested independently. */
    if (c->kernel && !c->no_ram) (void)disk_ram_apply(c);

    /* A rescan that lands while the sweep runs would replace the buffers it
     * just patched; the registry is written first, so repair it once more
     * without waiting.  The engine repeats this before the consistency gate. */
    if (c->kernel && !c->no_hook) {
        unsigned fix = (unsigned)sp_disk_devicemap_repair();
        if (fix)
            sp_log(SP_LOG_INFO,
                   "disk: DEVICEMAP repaired after the pool sweep (%u "
                   "write(s))", fix);
    }

    if (c->kernel && c->no_hook) {
        sp_log(SP_LOG_WARN,
               "disk: kernel mode with the IOCTL hook disarmed (--no-hook); "
               "only the registry/PnP cache and the pool sweep carry the "
               "replacement identity");
    } else if (c->kernel) {
        sp_log(SP_LOG_OK,
               "disk: kernel hook armed; IOCTL_STORAGE_QUERY_PROPERTY, WMI and "
               "SetupAPI now agree on the replacement identity");
    } else if (!reg_hits) {
        sp_log(SP_LOG_WARN,
               "disk: registry-only mode changed no PnP value; the disk serial "
               "is still the real one");
    } else {
        sp_log(SP_LOG_WARN,
               "disk: registry-only - WMI/SetupAPI show the new model; "
               "IOCTL_STORAGE_QUERY_PROPERTY still returns the real serial");
    }
    return 1;
}
/* Park unloads the IRP hook, so the descriptor is then served straight from the
 * storage stack's cached inquiry buffer - the one OP_DISK_RAM rewrote.  This
 * compares the live reply with the replacement identity recorded in the disk
 * journal (the same pair survives a process restart, unlike the apply plan) and
 * counts drives that still name the original hardware.  Read-only. */
int sp_disk_park_report(void) {
    sp_journal* j = sp_journal_open(JV_DISK);
    unsigned kind, bad = 0, seen = 0;
    char* tag;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    if (!j) return 0;
    while (sp_journal_next(j, &kind, &tag, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID oldid, newid, live;
        const char* p;
        int idx = -1;
        if (kind != SP_JK_BLOB || oldlen != sizeof oldid ||
            newlen != sizeof newid)
            continue;
        memcpy(&oldid, oldv, sizeof oldid);
        memcpy(&newid, newv, sizeof newid);
        p = strstr(oldid.path, "PhysicalDrive");
        if (p) idx = atoi(p + 13);
        if (idx < 0) continue;
        ++seen;
        if (!read_descriptor(idx, &live, 0)) continue;
        if (newid.serial[0] && strcmp(live.serial, newid.serial) != 0) {
            sp_log(SP_LOG_WARN,
                   "park: %s still returns serial \"%s\" (journal wants "
                   "\"%s\")", live.path, live.serial, newid.serial);
            ++bad;
        } else if (newid.model[0] && strcmp(live.model, newid.model) != 0) {
            sp_log(SP_LOG_WARN,
                   "park: %s returns the original model \"%s\" (journal wants "
                   "\"%s\")", live.path, live.model, newid.model);
            ++bad;
        }
    }
    sp_journal_close(j);
    if (seen && !bad)
        sp_log(SP_LOG_OK,
               "park: disk descriptor matches the journaled replacement "
               "identity with the image unloaded");
    return (int)bad;
}

int sp_disk_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_DISK);
    unsigned kind, spoofed = 0, original = 0, changed = 0;
    unsigned regs = 0, blobs = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) {
        sp_log(SP_LOG_WARN, "disk: no journal to verify");
        return 0;
    }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        unsigned char* live = NULL;
        DWORD livelen = 0, livetype = 0;

        if (kind == SP_JK_BLOB) { ++blobs; continue; }
        if (kind != SP_JK_REG) continue;
        ++regs;
        strcpy_s(full, sizeof full, name);
        if (!sp_journal_parts(full, &path, &val)) continue;
        if (!sp_reg_get(path, val, &livetype, &live, &livelen)) {
            if (absent) ++original; else ++changed;
            continue;
        }
        if (livetype == type && livelen == newlen &&
            memcmp(live, newv, newlen) == 0)
            ++spoofed;
        else if (!absent && livetype == type && livelen == oldlen &&
                 memcmp(live, oldv, oldlen) == 0)
            ++original;
        else
            ++changed;
        free(live);
    }
    sp_journal_close(j);

    if (!regs) {
        sp_log(SP_LOG_WARN,
               "disk: registry-only mode changed no PnP value; IOCTL serial is "
               "still real (blobs=%u)", blobs);
        sp_log(SP_LOG_WARN, "disk: SPOOFED=0 ORIGINAL=0 CHANGED=0");
        return 1;               /* applied nothing: not a successful verify */
    }
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "disk: SPOOFED=%u ORIGINAL=%u CHANGED=%u", spoofed, original, changed);
    return (int)(original + changed);
}

/* Read-only preflight report: what IOCTL_STORAGE_QUERY_PROPERTY still returns.
 * The kernel build only rewrites the PnP cache, so the storage descriptor
 * keeps the physical model and serial.  Changes nothing. */
int sp_disk_residual_report(void) {
    unsigned i, found = 0, misses = 0;
    for (i = 0; i < SP_MAX_DISKS && misses < 4; ++i) {
        SP_DISK_ID id;
        if (!read_descriptor((int)i, &id, 1)) { ++misses; continue; }
        misses = 0;
        sp_log(SP_LOG_WARN,
               "residual: %s model=\"%s\" rev=\"%s\" serial=\"%s\" "
               "(IOCTL_STORAGE_QUERY_PROPERTY)",
               id.path, id.model, id.rev, id.serial);
        ++found;
    }
    if (!found)
        sp_log(SP_LOG_INFO,
               "residual: no physical drive descriptor readable (elevation needed?)");
    return (int)found;
}

/* True when the PnP vendor key (Disk&Ven_..&Prod_<token>) names this model.
 * The token keeps hyphens but replaces spaces with underscores and may be
 * truncated, so a prefix match is the reliable test. */
static int key_prod_matches(const char* vendor_key, const char* model) {
    const char* p = find_ci(vendor_key, "Prod_");
    char norm[256];
    size_t i;
    if (!p) return 0;
    p += 5;
    for (i = 0; model[i] && i + 1 < sizeof norm; ++i)
        norm[i] = model[i] == ' ' ? '_' : model[i];
    norm[i] = 0;
    return p[0] && _strnicmp(p, norm, strlen(p)) == 0;
}

/* Walk the SCSI PnP cache and compare (or restore) FriendlyName/Model against
 * the IOCTL descriptor.  c==NULL means read-only.  Returns the number of
 * values restored when heal is set. */
static int disk_pnp_sync(SP_CTX* c, int heal, unsigned* mismatches) {
    static const char* names[] = { "FriendlyName", "Model" };
    unsigned i, misses = 0, bad = 0, fixed = 0;
    int dry = c ? c->dry_run : 1;

    for (i = 0; i < SP_MAX_DISKS && misses < 4; ++i) {
        SP_DISK_ID id;
        char model[128];
        char** vendors = NULL;
        unsigned vc = 0, vi;
        size_t m;

        if (!read_descriptor((int)i, &id, 1)) { ++misses; continue; }
        misses = 0;
        strcpy_s(model, sizeof model, id.model);
        m = strlen(model);
        while (m && model[m - 1] == ' ') model[--m] = 0;
        if (!model[0]) continue;

        if (!sp_reg_enum_subkeys(SCSI_ENUM_KEY, &vendors, &vc)) continue;
        for (vi = 0; vi < vc; ++vi) {
            char vpath[512];
            char** inst = NULL;
            unsigned ic = 0, ii;
            if (!key_prod_matches(vendors[vi], model)) continue;
            _snprintf_s(vpath, sizeof vpath, _TRUNCATE, "%s\\%s",
                        SCSI_ENUM_KEY, vendors[vi]);
            if (!sp_reg_enum_subkeys(vpath, &inst, &ic)) continue;
            for (ii = 0; ii < ic; ++ii) {
                char ipath[768];
                unsigned ni;
                _snprintf_s(ipath, sizeof ipath, _TRUNCATE, "%s\\%s",
                            vpath, inst[ii]);
                for (ni = 0; ni < sizeof names / sizeof names[0]; ++ni) {
                    char cur[512] = "";
                    if (!sp_reg_get_str(ipath, names[ni], cur, sizeof cur))
                        continue;
                    if (_stricmp(cur, model) == 0) continue;
                    ++bad;
                    if (!heal) {
                        sp_log(SP_LOG_WARN,
                               "consistency: MISMATCH disk %s \"%s\" != hardware "
                               "\"%s\"", names[ni], cur, model);
                        continue;
                    }
                    if (dry) {
                        sp_log(SP_LOG_INFO, "heal: disk %s \"%s\" -> \"%s\"",
                               names[ni], cur, model);
                        continue;
                    }
                    if (sp_reg_set_str(ipath, names[ni], model)) {
                        sp_log(SP_LOG_OK, "heal: disk %s -> \"%s\"", names[ni],
                               model);
                        ++fixed;
                    } else {
                        sp_log(SP_LOG_WARN, "heal: disk %s write failed (%lu)",
                               names[ni], GetLastError());
                    }
                }
            }
            sp_reg_free_list(inst, ic);
        }
        sp_reg_free_list(vendors, vc);
    }
    if (mismatches) *mismatches = bad;
    return (int)fixed;
}

int sp_disk_heal(SP_CTX* c) {
    unsigned bad = 0;
    int fixed = disk_pnp_sync(c, 1, &bad);
    if (c->dry_run) {
        sp_log(SP_LOG_INFO, "heal: disk PnP plan (%u mismatch(es))", bad);
        return 1;
    }
    if (bad && !fixed) {
        sp_log(SP_LOG_WARN,
               "heal: disk PnP values still disagree with the IOCTL descriptor");
        return 0;
    }
    sp_log(SP_LOG_OK, "heal: disk PnP rebuilt from IOCTL (%d value(s))", fixed);
    return 1;
}

int sp_disk_pnp_mismatch_report(void) {
    unsigned bad = 0;
    (void)disk_pnp_sync(NULL, 0, &bad);
    return (int)bad;
}

/* ---- read-only DEVICEMAP leak report ----------------------------------- */
/* After apply, the journal blob holds the real identity (oldid); the registry
 * copy should no longer contain any of it.  This walks the same LUN keys the
 * patch touched and counts values that still expose the real serial, model or
 * revision - the cross-check an anti-cheat performs against a spoofed cache. */
static int bin_contains(const unsigned char* b, DWORD len, const char* tok) {
    size_t n = strlen(tok), i;
    if (!n || len < n) return 0;
    for (i = 0; i + n <= len; ++i)
        if (memcmp(b + i, tok, n) == 0) return 1;
    return 0;
}

static int reg_has_token(const char* path, const char* name, const char* tok) {
    DWORD type = 0, len = 0;
    unsigned char* raw = NULL;
    int hit;
    if (!tok || !tok[0]) return 0;
    if (!sp_reg_get(path, name, &type, &raw, &len)) return 0;
    hit = bin_contains(raw, len, tok);
    free(raw);
    return hit;
}

typedef struct {
    const SP_DISK_ID* id;
    unsigned hits;
} LEAK_CTX;

static int leak_lun(void* ctx, const char* path) {
    LEAK_CTX* k = (LEAK_CTX*)ctx;
    char oa[64];
    unsigned h = 0;
    h += reg_has_token(path, "SerialNumber", k->id->serial);
    h += reg_has_token(path, "Identifier", k->id->model);
    h += reg_has_token(path, "Identifier", k->id->rev);
    h += reg_has_token(path, "InquiryData", k->id->model);
    h += reg_has_token(path, "DeviceIdentifierPage", k->id->serial);
    if (ascii_alnum_form(k->id->serial, oa, sizeof oa))
        h += reg_has_token(path, "DeviceIdentifierPage", oa);
    k->hits += h;
    return 0;
}

int sp_disk_devicemap_report(void) {
    sp_journal* j = sp_journal_open(JV_DISK);
    unsigned kind, hits = 0, disks = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;

    if (!j) {
        sp_log(SP_LOG_INFO,
               "consistency: DEVICEMAP check skipped (no disk journal)");
        return 0;
    }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID id;
        LEAK_CTX k;
        if (kind != SP_JK_BLOB || oldlen != sizeof id) continue;
        memcpy(&id, oldv, sizeof id);
        k.id = &id;
        k.hits = 0;
        devicemap_luns(DEVMAP_KEY, 0, leak_lun, &k);
        if (k.hits) {
            sp_log(SP_LOG_WARN,
                   "consistency: MISMATCH DEVICEMAP still exposes \"%s\" "
                   "(serial \"%s\", %u value(s))", id.model, id.serial, k.hits);
            hits += k.hits;
        }
        ++disks;
    }
    sp_journal_close(j);
    if (!disks) return 0;
    if (!hits)
        sp_log(SP_LOG_OK,
               "consistency: DEVICEMAP inquiry mirror matches the spoofed "
               "identity");
    return (int)hits;
}

/* Re-apply the journal's old -> new pairs to HARDWARE\DEVICEMAP\Scsi without
 * recording them again.  MSFT_StorageProvider's Discover call performs a bus
 * rescan; the port driver re-registers the LUN asynchronously and can write the
 * real inquiry back into DEVICEMAP after the apply's registry pass.  The full
 * apply saw exactly that on the SATA disk: the registry patch reported three
 * changed values, the same three carried the real model/serial again by the
 * consistency check, and only the NVMe disk kept the replacement.  Restore
 * still uses the original records, so the repair is a plain overwrite of
 * whatever the port driver put back.  Returns the number of values rewritten. */
int sp_disk_devicemap_repair(void) {
    sp_journal* j = sp_journal_open(JV_DISK);
    unsigned kind, fixed = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;

    if (!j) return 0;
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID oldid, newid;
        if (kind != SP_JK_BLOB || oldlen != sizeof oldid ||
            newlen != sizeof newid)
            continue;
        memcpy(&oldid, oldv, sizeof oldid);
        memcpy(&newid, newv, sizeof newid);
        fixed += (unsigned)patch_devicemap(NULL, &oldid, &newid);
    }
    sp_journal_close(j);
    return (int)fixed;
}
/* ---- offline selftest for the DEVICEMAP value editors ------------------- */
/* The buffers below reproduce the two layouts this machine actually writes:
 * a SATA LUN (28-char Identifier with the model at +8 and the 4-char revision
 * at +24; 36-byte InquiryData with the model at +16 and the revision at +32)
 * and an NVMe LUN (DeviceIdentifierPage carrying "eui." followed by the serial
 * in ASCII hex, which is why the editors also try the alphanumeric form). */
int sp_disk_selftest(void) {
    SP_DISK_ID oldid, newid;
    unsigned char b[12];
    unsigned char seg[16];
    unsigned char idb[29];
    unsigned char inq[36];
    unsigned char dev[44];
    unsigned char eui[16];
    int fails = 0;
    memset(&oldid, 0, sizeof oldid);
    memset(&newid, 0, sizeof newid);
    strcpy_s(oldid.model, sizeof oldid.model, "TOSHIBA-TR200");
    strcpy_s(oldid.rev, sizeof oldid.rev, "SBFA13.1");
    strcpy_s(oldid.serial, sizeof oldid.serial, "98TB7533K4FP");
    strcpy_s(newid.model, sizeof newid.model, "TOSHIBA-TR262");
    strcpy_s(newid.rev, sizeof newid.rev, "QWER99.9");
    strcpy_s(newid.serial, sizeof newid.serial, "11TB9933M7GQ");
    /* Every occurrence is replaced, same length in and out. */
    memset(b, 0, sizeof b);
    memcpy(b, "ABC123ABC", 9);
    if (bin_replace(b, 9, "ABC", "XYZ") != 2 || memcmp(b, "XYZ123XYZ", 9) != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: bin_replace FAIL");
        ++fails;
    }
    /* Fixed-width identifier segment: only the matched prefix is overwritten,
     * so the space/NUL padding stays. */
    memset(seg, ' ', sizeof seg);
    memcpy(seg, "TOSHIBA-TR200", 13);
    if (!seg_put(seg, sizeof seg, "TOSHIBA-TR200", "TOSHIBA-TR262") ||
        memcmp(seg, "TOSHIBA-TR262   ", 16) != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: seg_put FAIL");
        ++fails;
    }
    /* A shorter replacement cannot be written into a wider run without moving
     * the following field; the editor must refuse instead of truncating. */
    if (seg_put(seg, sizeof seg, "TOSHIBA-TR262", "TOSHIBA")) {
        sp_log(SP_LOG_ERR, "disk selftest: seg_put short-run guard FAIL");
        ++fails;
    }
    /* Identifier: "        TOSHIBA-TR200   SBFA" + NUL. */
    memset(idb, 0, sizeof idb);
    memcpy(idb, "        TOSHIBA-TR200   SBFA", 28);
    if (!edit_identifier(idb, sizeof idb, &oldid, &newid) ||
        memcmp(idb + 8, "TOSHIBA-TR262   ", 16) != 0 ||
        memcmp(idb + 24, "QWER", 4) != 0 || idb[28] != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: Identifier layout FAIL");
        ++fails;
    }
    /* InquiryData: model at +16 with the terminator preserved, revision +32. */
    memset(inq, 0, sizeof inq);
    memcpy(inq + 16, "TOSHIBA-TR200", 13);
    inq[30] = inq[31] = ' ';
    memcpy(inq + 32, "SBFA", 4);
    if (!edit_inquiry(inq, sizeof inq, &oldid, &newid) ||
        memcmp(inq + 16, "TOSHIBA-TR262", 13) != 0 || inq[29] != 0 ||
        memcmp(inq + 32, "QWER", 4) != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: InquiryData layout FAIL");
        ++fails;
    }
    /* NVMe DeviceIdentifierPage: 8-byte header, "eui." and the serial in hex.
     * The alphanumeric form of the serial is what appears there, so the plain
     * dotted serial must not match on its own. */
    strcpy_s(oldid.serial, sizeof oldid.serial,
             "0000_0000_0000_0000_707C_18B1_FEF5_25A5.");
    strcpy_s(newid.serial, sizeof newid.serial,
             "1111_1111_1111_1111_8A9D_29C2_0F06_36B6.");
    memset(dev, 0, sizeof dev);
    dev[1] = 0x83; dev[3] = 0x28;
    dev[4] = 3; dev[5] = 8; dev[7] = 0x24;
    memcpy(dev + 8, "eui.0000000000000000707C18B1FEF525A5", 36);
    if (!edit_devid(dev, sizeof dev, &oldid, &newid) ||
        memcmp(dev + 8, "eui.11111111111111118A9D29C20F0636B6", 36) != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: DeviceIdentifierPage FAIL");
        ++fails;
    }
    /* SATA page carries a raw 8-byte EUI, not the serial: nothing must change. */
    memset(eui, 0, sizeof eui);
    eui[1] = 0x83; eui[3] = 0x0C;
    eui[8] = 0x58; eui[9] = 0xCE; eui[15] = 0x3C;
    strcpy_s(oldid.serial, sizeof oldid.serial, "98TB7533K4FP");
    if (edit_devid(eui, sizeof eui, &oldid, &newid)) {
        sp_log(SP_LOG_ERR, "disk selftest: EUI false positive FAIL");
        ++fails;
    }
    /* Leak check primitive: after the edits the old tokens are gone. */
    if (!bin_contains((const unsigned char*)"xx98TB7533K4FPyy", 16,
                      "98TB7533K4FP") ||
        bin_contains((const unsigned char*)"xx11TB9933M7GQyy", 16,
                     "98TB7533K4FP")) {
        sp_log(SP_LOG_ERR, "disk selftest: leak match FAIL");
        ++fails;
    }
    if (!fails)
        sp_log(SP_LOG_OK,
               "disk selftest: DEVICEMAP editors ok (SATA + NVMe layouts)");
    return fails == 0;
}

/* ---- C1-C5: read-only capture report ----------------------------------- */
/* Prints what each ring-0 path returns for every physical drive.  Run before
 * apply (Originals) and again after apply (`diskcheck` is the pass/fail
 * variant).  Everything here is a read; no journal and no seed write. */
int sp_disk_probe_report(void) {
    unsigned i, found = 0, misses = 0;

    sp_log(SP_LOG_INFO,
           "diskprobe: read-only capture of descriptor, StorageDeviceId, "
           "NVMe Identify, ATA IDENTIFY and SCSI VPD 0x80/0x83");
    for (i = 0; i < SP_MAX_DISKS && misses < 4; ++i) {
        SP_DISK_ID id;
        if (!read_identity((int)i, &id, 2)) { ++misses; continue; }
        misses = 0;
        ++found;
        sp_log(SP_LOG_INFO, "%s: bus=%u", id.path, id.bus_type);
        sp_log(SP_LOG_INFO, "  descriptor serial=\"%s\" model=\"%s\" rev=\"%s\"",
               id.serial, id.model, id.rev);
        if (id.ata_serial_len) {
            char s[24], f[12], m[44], w[17];
            ata_decode(id.ata_serial, 20, s, sizeof s);
            ata_decode(id.ata_fw, 8, f, sizeof f);
            ata_decode(id.ata_model, 40, m, sizeof m);
            bytes_to_hex_u(id.ata_wwid, 8, w, 1);
            sp_log(SP_LOG_INFO,
                   "  ATA IDENTIFY serial=\"%s\" fw=\"%s\" model=\"%s\" WWID=%s",
                   s, f, m, w);
        }
        if (id.nvme_sn_len) {
            char s[24], m[44], f[12];
            plain_decode(id.nvme_sn, 20, s, sizeof s);
            plain_decode(id.nvme_mn, 40, m, sizeof m);
            plain_decode(id.nvme_fr, 8, f, sizeof f);
            sp_log(SP_LOG_INFO,
                   "  NVMe Identify Controller SN=\"%s\" MN=\"%s\" FR=\"%s\"",
                   s, m, f);
        }
        if (id.nguid_len == 16) {
            char g[48];
            bytes_to_hex_u(id.nguid, 16, g, 1);
            sp_log(SP_LOG_INFO, "  NGUID=%s", g);
            if (id.eui64_len == 8) {
                char e[17];
                bytes_to_hex_u(id.eui64, 8, e, 1);
                sp_log(SP_LOG_INFO, "  EUI64=%s", e);
            }
            nguid_group_text(id.nguid, g, sizeof g);
            sp_log(SP_LOG_INFO, "  NGUID text=%s", g);
        }
        if (id.naa_len >= 8) {
            char w[17];
            bytes_to_hex_u(id.naa, 8, w, 1);
            sp_log(SP_LOG_INFO, "  NAA=%s", w);
        }
        if (id.scsi_serial_len)
            sp_log(SP_LOG_INFO, "  VPD 0x80=\"%s\"", id.scsi_serial);
    }
    if (!found)
        sp_log(SP_LOG_WARN,
               "diskprobe: no physical drive opened (elevation needed?)");
    return (int)found;
}

/* ---- C6-C9: journal-vs-live pass/fail ---------------------------------- */
/* For each journaled old/new SP_DISK_ID, read every live path and require the
 * replacement bytes.  This is the check that proves the resident interceptor
 * is actually rewriting the reply rather than only the registry mirror. */
int sp_disk_vector_check(void) {
    sp_journal* j = sp_journal_open(JV_DISK);
    unsigned kind, fails = 0, disks = 0, skipped = 0;
    char* tag;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    int raw_ok = sp_is_admin();

    if (!j) {
        sp_log(SP_LOG_WARN, "diskcheck: no disk journal - apply first");
        return 1;
    }
    while (sp_journal_next(j, &kind, &tag, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID o, w, live;
        const char* p;
        int idx = -1;
        if (kind != SP_JK_BLOB || oldlen != sizeof o || newlen != sizeof w)
            continue;
        memcpy(&o, oldv, sizeof o);
        memcpy(&w, newv, sizeof w);
        p = strstr(o.path, "PhysicalDrive");
        if (p) idx = atoi(p + 13);
        if (idx < 0) continue;
        ++disks;
        if (!read_identity(idx, &live, 0)) {
            sp_log(SP_LOG_WARN, "diskcheck: %s cannot be opened", o.path);
            ++fails;
            continue;
        }
        if (w.serial[0] && strcmp(live.serial, w.serial) != 0) {
            sp_log(SP_LOG_WARN,
                   "diskcheck: %s descriptor serial is \"%s\", journal wants "
                   "\"%s\"", o.path, live.serial, w.serial);
            ++fails;
        }
        if (w.model[0] && strcmp(live.model, w.model) != 0) {
            sp_log(SP_LOG_WARN,
                   "diskcheck: %s descriptor model is \"%s\", journal wants "
                   "\"%s\"", o.path, live.model, w.model);
            ++fails;
        }
        if (w.rev[0] && strcmp(live.rev, w.rev) != 0) {
            sp_log(SP_LOG_WARN,
                   "diskcheck: %s descriptor rev is \"%s\", journal wants "
                   "\"%s\"", o.path, live.rev, w.rev);
            ++fails;
        }
        if (!raw_ok) { ++skipped; continue; }
        if (w.ata_serial_len && live.ata_serial_len != w.ata_serial_len) {
            sp_log(SP_LOG_WARN, "diskcheck: %s ATA IDENTIFY path did not "
                   "answer", o.path);
            ++fails;
        } else if (w.ata_serial_len &&
                   memcmp(live.ata_serial, w.ata_serial, w.ata_serial_len) != 0) {
            sp_log(SP_LOG_WARN, "diskcheck: %s ATA serial bytes are real",
                   o.path);
            ++fails;
        }
        if (w.ata_model_len && live.ata_model_len == w.ata_model_len &&
            memcmp(live.ata_model, w.ata_model, w.ata_model_len) != 0) {
            sp_log(SP_LOG_WARN, "diskcheck: %s ATA model bytes are real",
                   o.path);
            ++fails;
        }
        if (w.ata_wwid_len && live.ata_wwid_len == w.ata_wwid_len &&
            memcmp(live.ata_wwid, w.ata_wwid, w.ata_wwid_len) != 0) {
            sp_log(SP_LOG_WARN, "diskcheck: %s ATA WWID bytes are real",
                   o.path);
            ++fails;
        }
        if (w.nvme_sn_len && live.nvme_sn_len == w.nvme_sn_len &&
            memcmp(live.nvme_sn, w.nvme_sn, w.nvme_sn_len) != 0) {
            sp_log(SP_LOG_WARN, "diskcheck: %s NVMe controller serial is real",
                   o.path);
            ++fails;
        }
        if (w.nvme_mn_len && live.nvme_mn_len == w.nvme_mn_len &&
            memcmp(live.nvme_mn, w.nvme_mn, w.nvme_mn_len) != 0) {
            sp_log(SP_LOG_WARN, "diskcheck: %s NVMe controller model is real",
                   o.path);
            ++fails;
        }
        if (w.nguid_len == 16) {
            if (live.nguid_len != 16 ||
                memcmp(live.nguid, w.nguid, 16) != 0) {
                sp_log(SP_LOG_WARN, "diskcheck: %s NVMe NGUID is real",
                       o.path);
                ++fails;
            }
        }
        if (w.eui64_len == 8) {
            if (live.eui64_len != 8 ||
                memcmp(live.eui64, w.eui64, 8) != 0) {
                sp_log(SP_LOG_WARN, "diskcheck: %s NVMe EUI64 is real",
                       o.path);
                ++fails;
            }
        }
        if (w.naa_len >= 8) {
            if (live.naa_len < 8 || memcmp(live.naa, w.naa, 8) != 0) {
                sp_log(SP_LOG_WARN, "diskcheck: %s NAA/WWID is real",
                       o.path);
                ++fails;
            }
        }
        if (w.scsi_serial_len &&
            strcmp(live.scsi_serial, w.scsi_serial) != 0) {
            sp_log(SP_LOG_WARN,
                   "diskcheck: %s VPD 0x80 is \"%s\", journal wants \"%s\"",
                   o.path, live.scsi_serial, w.scsi_serial);
            ++fails;
        }
    }
    sp_journal_close(j);
    if (skipped)
        sp_log(SP_LOG_WARN,
               "diskcheck: %u drive(s) checked for descriptor strings only; "
               "run elevated to read ATA/NVMe/SCSI raw paths", skipped);
    if (!disks) {
        sp_log(SP_LOG_WARN, "diskcheck: journal holds no disk blob");
        return 1;
    }
    sp_log(fails ? SP_LOG_WARN : SP_LOG_OK,
           "diskcheck: %u drive(s), %u failure(s)", disks, fails);
    return (int)fails;
}

/* ---- plan report: what apply will send to the kernel -------------------- */
/* Read-only.  Builds the replacement identity and the exact same-length byte
 * vectors exactly as apply will, then prints them so the plan can be checked
 * before anything is armed or journaled. */
int sp_disk_plan_report(void) {
    static SP_DISK_ID old[SP_MAX_DISKS], neu[SP_MAX_DISKS];
    static SP_RULE rules[SP_MAX_DISKS];
    unsigned i, found = 0, misses = 0, nrules, v;

    memset(old, 0, sizeof old);
    memset(neu, 0, sizeof neu);
    memset(rules, 0, sizeof rules);
    for (i = 0; i < SP_MAX_DISKS && misses < 4; ++i) {
        if (!read_identity((int)i, &old[found], 1)) { ++misses; continue; }
        misses = 0;
        ++found;
    }
    if (!found) {
        sp_log(SP_LOG_WARN, "diskplan: no physical drive opened");
        return 0;
    }
    for (i = 0; i < found; ++i) make_replacement(&old[i], &neu[i]);
    nrules = disk_make_rules(rules, SP_MAX_DISKS, old, neu, found);
    for (i = 0; i < nrules; ++i) {
        SP_RULE* r = &rules[i];
        sp_log(SP_LOG_INFO, "%s: bus=%u", old[i].path, old[i].bus_type);
        sp_log(SP_LOG_INFO, "  serial \"%s\" -> \"%s\"",
               old[i].serial, neu[i].serial);
        sp_log(SP_LOG_INFO, "  model  \"%s\" -> \"%s\"",
               old[i].model, neu[i].model);
        sp_log(SP_LOG_INFO, "  rev    \"%s\" -> \"%s\"",
               old[i].rev, neu[i].rev);
        if (old[i].nguid_len == 16) {
            char a[48], b[48];
            nguid_group_text(old[i].nguid, a, sizeof a);
            nguid_group_text(neu[i].nguid, b, sizeof b);
            sp_log(SP_LOG_INFO, "  NGUID  %s -> %s", a, b);
        }
        if (old[i].eui64_len == 8) {
            char a[17], b[17];
            bytes_to_hex_u(old[i].eui64, 8, a, 1);
            bytes_to_hex_u(neu[i].eui64, 8, b, 1);
            sp_log(SP_LOG_INFO, "  EUI64  %s -> %s", a, b);
        }
        if (old[i].naa_len >= 8) {
            char a[17], b[17];
            bytes_to_hex_u(old[i].naa, 8, a, 1);
            bytes_to_hex_u(neu[i].naa, 8, b, 1);
            sp_log(SP_LOG_INFO, "  NAA    %s -> %s", a, b);
        }
        sp_log(SP_LOG_INFO, "  vectors=%u", r->vec_count);
        for (v = 0; v < r->vec_count; ++v)
            sp_log(SP_LOG_INFO, "    vec[%u] tag=%u len=%u", v,
                   r->vec[v].tag, r->vec[v].len);
    }
    sp_log(SP_LOG_OK, "diskplan: %u rule(s) ready", nrules);
    return (int)nrules;
}

/* Re-arm a resident image from the existing disk journal, without touching the
 * registry or re-reading the hardware.  This is what recovers a machine whose
 * image was unloaded while the journal (and therefore the original identity)
 * is still intact; it is also the fast path a logon task can use after the
 * driver has been staged. */
int sp_disk_rearm(void) {
    sp_journal* j;
    static SP_RULE rules[SP_MAX_DISKS];
    SP_DISK_HDR hdr;
    SP_REP rep;
    unsigned kind, n = 0, disks = 0;
    char* tag;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;

    if (!sp_driver_ready()) {
        sp_log(SP_LOG_ERR,
               "rearm: kernel image not loaded - run `driver --no-park` first");
        return 0;
    }
    j = sp_journal_open(JV_DISK);
    if (!j) {
        sp_log(SP_LOG_WARN, "rearm: no disk journal - run apply first");
        return 0;
    }
    memset(rules, 0, sizeof rules);
    while (n < SP_MAX_DISKS &&
           sp_journal_next(j, &kind, &tag, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID o, w;
        if (kind != SP_JK_BLOB || oldlen != sizeof o || newlen != sizeof w)
            continue;
        memcpy(&o, oldv, sizeof o);
        memcpy(&w, newv, sizeof w);
        n += disk_make_rules(&rules[n], SP_MAX_DISKS - n, &o, &w, 1);
        ++disks;
    }
    sp_journal_close(j);
    if (!n) {
        sp_log(SP_LOG_WARN, "rearm: journal holds no usable disk rule");
        return 0;
    }
    memset(&hdr, 0, sizeof hdr);
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_disk(&hdr, rules, n, 1, &rep, 5000) || rep.status < 0) {
        sp_log(SP_LOG_ERR,
               "rearm: kernel rejected the rules (status 0x%08x, stage 0x%02x)",
               (unsigned)rep.status, rep.stage);
        return 0;
    }
    sp_log(SP_LOG_OK,
           "rearm: %u journaled drive(s) armed in the resident image (%u rule(s), "
           "hits=%llu)", disks, n, (unsigned long long)rep.hits);
    return 1;
}
