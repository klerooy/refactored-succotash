/* spoof_gpu.c - GPU identity vector.
 *
 * DXGI's IDXGIAdapter::GetDesc().Description is filled from the PnP device
 * description, so the same string is written everywhere the display stack
 * caches it: the class key (DriverDesc, AdapterString, ChipType, BiosString),
 * the Control\Video mirror, and the DEVPKEY_Device_DeviceDesc/FriendlyName
 * properties.  The adapter is restarted so the video port re-reads the key.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <setupapi.h>
#include <devguid.h>
#include <devpkey.h>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "uuid.lib")

/* Reply vectors for the GPU UUID: bit0 the NVAPI control dispatch, bit1 the
 * D3DKMTEscape response.  The command line can isolate one vector so a failure
 * names the path instead of the whole feature. */
unsigned sp_gpu_mode = 3;

#define GPU_CLASS_KEY \
    "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}"
#define VIDEO_KEY "SYSTEM\\CurrentControlSet\\Control\\Video"

typedef struct {
    char key[512];
    char old_name[256];
    char new_name[256];
    unsigned bytes;
} GPU;

static void pick_gpu(char* out, size_t cap, const char* src) {
    /* The installed card is a 4070 SUPER.  A candidate that is the real model
     * is never offered: after a restore the live name can be an older spoof
     * (e.g. 4060 Ti), so excluding only the live string is not enough. */
    static const char* nvidia[] = {
        "NVIDIA GeForce RTX 5070",
        "NVIDIA GeForce RTX 5080",
        "NVIDIA GeForce RTX 4080 SUPER",
        "NVIDIA GeForce RTX 3080 Ti",
        "NVIDIA GeForce RTX 4060 Ti"
    };
    static const char* amd[] = {
        "AMD Radeon RX 7800 XT",
        "AMD Radeon RX 6700 XT",
        "AMD Radeon RX 7600",
        "AMD Radeon RX 9070 XT"
    };
    static const char* intel[] = {
        "Intel Arc A770 Graphics",
        "Intel Arc B580 Graphics"
    };
    const char** list = nvidia;
    unsigned n = sizeof nvidia / sizeof nvidia[0];
    unsigned pick = 0, tries;
    if (src && (strstr(src, "AMD") || strstr(src, "Radeon"))) {
        list = amd; n = sizeof amd / sizeof amd[0];
    } else if (src && strstr(src, "Intel")) {
        list = intel; n = sizeof intel / sizeof intel[0];
    }
    sp_id_reset(src && src[0] ? src : "gpu");
    /* Never keep the model that is already installed: a same-name "spoof" is
     * worse than no spoof, because it looks applied in the journal while DXGI,
     * SetupAPI and WMI still report the real card (this happened with the
     * random pick landing on the original 4070 SUPER). */
    for (tries = 0; tries < 64; ++tries) {
        pick = sp_id32() % n;
        if (!src || _stricmp(list[pick], src) != 0) break;
    }
    if (src && _stricmp(list[pick], src) == 0)
        pick = (pick + 1) % n;
    strcpy_s(out, cap, list[pick]);
}

int sp_gpu_apply(SP_CTX* c, int restore) {
    char** subs = NULL;
    unsigned count = 0, i;
    sp_journal* j;
    unsigned done = 0;

    if (restore) {
        unsigned drift = 0;
        sp_journal* rj = sp_journal_open(JV_GPU);
        char** subs = NULL;
        unsigned count = 0;
        if (rj) {
            unsigned kind;
            char* name;
            DWORD type, oldlen, newlen;
            unsigned char *oldv, *newv;
            int absent;
            while (sp_journal_next(rj, &kind, &name, &type, &oldv, &oldlen,
                                  &absent, &newv, &newlen)) {
                wchar_t wold[256];
                if (kind != SP_JK_BLOB || oldlen == 0 || oldlen > 255) continue;
                MultiByteToWideChar(CP_ACP, 0, (const char*)oldv, -1, wold, 256);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, name,
                                     &DEVPKEY_Device_DeviceDesc.fmtid,
                                     DEVPKEY_Device_DeviceDesc.pid, wold);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, name,
                                     &DEVPKEY_Device_FriendlyName.fmtid,
                                     DEVPKEY_Device_FriendlyName.pid, wold);
            }
            sp_journal_close(rj);
        }
        {
            int n = sp_journal_revert(JV_GPU, c->force, &drift);
            if (n == -1) {
                sp_log(SP_LOG_WARN, "gpu: no journal to restore");
                return 0;
            }
            if (n == -2) {
                sp_log(SP_LOG_ERR,
                       "gpu: one or more restore writes failed; journal kept");
                return 0;
            }
            if (drift && !c->force) {
                sp_log(SP_LOG_WARN,
                       "gpu: %u value(s) drifted; journal kept (use --force)",
                       drift);
                return 0;
            }
        }
        sp_restart_device(&GUID_DEVCLASS_DISPLAY, NULL, 3000);
        sp_journal_remove(JV_GPU);
        sp_log(SP_LOG_OK, "gpu: restored, drift=%u", drift);
        return 1;
    }

    if (!sp_reg_enum_subkeys(GPU_CLASS_KEY, &subs, &count) || !count) {
        sp_log(SP_LOG_ERR, "gpu: no display class entries");
        return 0;
    }

    j = sp_journal_begin(JV_GPU);
    if (!j) { sp_reg_free_list(subs, count); return 0; }

    for (i = 0; i < count; ++i) {
        char path[512];
        char desc[256] = "";
        char adap[256] = "";
        char chip[256] = "";
        char bios[256] = "";
        char newdesc[256], newchip[256];

        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", GPU_CLASS_KEY, subs[i]);
        if (!sp_reg_get_str(path, "DriverDesc", desc, sizeof desc)) continue;
        sp_reg_get_str(path, "HardwareInformation.AdapterString", adap, sizeof adap);
        sp_reg_get_str(path, "HardwareInformation.ChipType", chip, sizeof chip);
        sp_reg_get_str(path, "HardwareInformation.BiosString", bios, sizeof bios);

        pick_gpu(newdesc, sizeof newdesc, desc);
        strcpy_s(newchip, sizeof newchip, newdesc);
        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "gpu: \"%s\" -> \"%s\"", desc, newdesc);
            continue;
        }

        /* PnP description properties are what SetupAPI and DXGI expose.  Write
         * them and restart first: the display driver repopulates its
         * HardwareInformation strings during adapter start, so the class-key
         * copies are written afterwards and stay in place until the next
         * start. */
        {
            char inst[512];
            if (sp_get_device_instance(&GUID_DEVCLASS_DISPLAY, SPDRP_DEVICEDESC,
                                       desc, inst, sizeof inst)) {
                wchar_t wnew[256];
                MultiByteToWideChar(CP_ACP, 0, newdesc, -1, wnew, 256);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, inst,
                                     &DEVPKEY_Device_DeviceDesc.fmtid,
                                     DEVPKEY_Device_DeviceDesc.pid, wnew);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, inst,
                                     &DEVPKEY_Device_FriendlyName.fmtid,
                                     DEVPKEY_Device_FriendlyName.pid, wnew);
                sp_journal_blob(j, inst, desc, (DWORD)strlen(desc) + 1,
                                newdesc, (DWORD)strlen(newdesc) + 1);
                sp_restart_device(&GUID_DEVCLASS_DISPLAY, inst, 4000);
            } else {
                sp_restart_device_by_key(&GUID_DEVCLASS_DISPLAY, desc, NULL, 4000);
            }
        }

#define JSTR(name, value) do { \
            unsigned char* ov = NULL; DWORD ol = 0, ot = 0; \
            int had = sp_reg_get(path, (name), &ot, &ov, &ol); \
            if (sp_reg_set_str(path, (name), (value))) \
                sp_journal_reg(j, path, (name), REG_SZ, ov, ol, !had, \
                               (value), (DWORD)strlen(value) + 1); \
            free(ov); \
        } while (0)

        JSTR("DriverDesc", newdesc);
        JSTR("HardwareInformation.AdapterString", newdesc);
        JSTR("HardwareInformation.ChipType", newchip);
        /* Win32_VideoController.VideoProcessor is read from this value, and the
         * adapter start rewrites it from the miniport, so it has to be stored
         * after the restart like the HardwareInformation block. */
        JSTR("VideoProcessor", newchip);
        if (bios[0]) {
            char nb[256];
            sp_mutate_serial(bios, nb, sizeof nb);
            JSTR("HardwareInformation.BiosString", nb);
        }
        {
            /* HardwareInformation.qwMemorySize is left alone: it is the VRAM
             * size DXGI reports, and contradicting the physical framebuffer is
             * what makes games misbehave. */
        }
#undef JSTR

        /* Mirror under Control\Video\{adapter}\0000.., which the video port
         * reads when it builds the adapter description.  Match the old or the
         * new name: the restart may already have refreshed it. */
        {
            char** vids = NULL;
            unsigned vc = 0, vi;
            if (sp_reg_enum_subkeys(VIDEO_KEY, &vids, &vc)) {
                for (vi = 0; vi < vc; ++vi) {
                    unsigned port;
                    for (port = 0; port < 4; ++port) {
                        char vpath[512], vdesc[256] = "";
                        _snprintf_s(vpath, sizeof vpath, _TRUNCATE,
                                    "%s\\%s\\%04u", VIDEO_KEY, vids[vi], port);
                        if (!sp_reg_get_str(vpath, "DriverDesc", vdesc, sizeof vdesc))
                            continue;
                        if (_stricmp(vdesc, desc) != 0 &&
                            _stricmp(vdesc, newdesc) != 0) continue;
                        {
                            unsigned char* ov = NULL; DWORD ol = 0, ot = 0;
                            int had = sp_reg_get(vpath, "DriverDesc", &ot, &ov, &ol);
                            if (sp_reg_set_str(vpath, "DriverDesc", newdesc))
                                sp_journal_reg(j, vpath, "DriverDesc", REG_SZ,
                                               ov, ol, !had, newdesc,
                                               (DWORD)strlen(newdesc) + 1);
                            free(ov);
                        }
                    }
                }
                sp_reg_free_list(vids, vc);
            }
        }
        sp_log(SP_LOG_OK, "gpu: \"%s\" -> \"%s\"", desc, newdesc);
        ++done;
    }
    sp_reg_free_list(subs, count);

    if (!done) {
        sp_journal_abort(j);
        if (!c->dry_run) sp_log(SP_LOG_ERR, "gpu: nothing applied");
        return c->dry_run ? 1 : 0;
    }
    if (!c->dry_run && !sp_journal_commit(j)) {
        sp_journal_abort(j);
        return 0;
    }
    return 1;
}

/* Rebuild the display name from the string the miniport publishes after an
 * adapter start, not from the journal.  A journal that recorded an already
 * spoofed name as its "original" leaves restore with nothing truthful to put
 * back; the adapter's own HardwareInformation.AdapterString is written by the
 * driver from the chip, so it survives that corruption. */
int sp_gpu_repair(SP_CTX* c) {
    char** subs = NULL;
    unsigned count = 0, i;
    int fixed_any = 0;

    if (!sp_is_admin() && !c->dry_run) {
        sp_log(SP_LOG_ERR, "gpu: repair needs an elevated prompt");
        return 0;
    }
    if (!c->dry_run) {
        /* The display driver repopulates HardwareInformation.* during adapter
         * start, so restart first and only then trust AdapterString. */
        sp_log(SP_LOG_INFO, "gpu: restarting the adapter to refresh the real strings");
        sp_restart_device(&GUID_DEVCLASS_DISPLAY, NULL, 5000);
    }
    if (!sp_reg_enum_subkeys(GPU_CLASS_KEY, &subs, &count) || !count) {
        sp_log(SP_LOG_ERR, "gpu: no display class entries");
        return 0;
    }

    for (i = 0; i < count; ++i) {
        char path[512];
        char real[256] = "", desc[256] = "", chip[256] = "", proc[256] = "";

        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", GPU_CLASS_KEY, subs[i]);
        if (!sp_reg_get_str(path, "DriverDesc", desc, sizeof desc) || !desc[0])
            continue;   /* Configuration / Properties, not an adapter key */
        if (!sp_reg_get_str(path, "HardwareInformation.AdapterString",
                            real, sizeof real) || !real[0]) {
            sp_log(SP_LOG_WARN, "gpu %s: adapter string is empty, skipped", subs[i]);
            continue;
        }
        sp_reg_get_str(path, "HardwareInformation.ChipType", chip, sizeof chip);
        sp_reg_get_str(path, "VideoProcessor", proc, sizeof proc);

        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "gpu %s: \"%s\" -> \"%s\" (real adapter string)",
                   subs[i], desc, real);
            ++fixed_any;
            continue;
        }

        /* PnP description first: DXGI and SetupAPI read this, not the class
         * key.  Match the instance by its current (possibly spoofed) name. */
        {
            char inst[512];
            char match[256];
            strcpy_s(match, sizeof match, desc[0] ? desc : real);
            if (sp_get_device_instance(&GUID_DEVCLASS_DISPLAY, SPDRP_DEVICEDESC,
                                       match, inst, sizeof inst)) {
                wchar_t wreal[256];
                MultiByteToWideChar(CP_ACP, 0, real, -1, wreal, 256);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, inst,
                                     &DEVPKEY_Device_DeviceDesc.fmtid,
                                     DEVPKEY_Device_DeviceDesc.pid, wreal);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, inst,
                                     &DEVPKEY_Device_FriendlyName.fmtid,
                                     DEVPKEY_Device_FriendlyName.pid, wreal);
                sp_restart_device(&GUID_DEVCLASS_DISPLAY, inst, 4000);
            } else {
                sp_log(SP_LOG_WARN, "gpu %s: device instance for \"%s\" not found",
                       subs[i], match);
            }
        }

        sp_reg_set_str(path, "DriverDesc", real);
        sp_reg_set_str(path, "HardwareInformation.AdapterString", real);
        sp_reg_set_str(path, "HardwareInformation.ChipType", real);
        sp_reg_set_str(path, "VideoProcessor", real);

        /* Keep the video port mirror in step; it caches the same description. */
        {
            char** vids = NULL;
            unsigned vc = 0, vi;
            if (sp_reg_enum_subkeys(VIDEO_KEY, &vids, &vc)) {
                for (vi = 0; vi < vc; ++vi) {
                    unsigned port;
                    for (port = 0; port < 4; ++port) {
                        char vpath[512], vdesc[256] = "";
                        _snprintf_s(vpath, sizeof vpath, _TRUNCATE,
                                    "%s\\%s\\%04u", VIDEO_KEY, vids[vi], port);
                        if (!sp_reg_get_str(vpath, "DriverDesc", vdesc, sizeof vdesc))
                            continue;
                        if (_stricmp(vdesc, desc) != 0 &&
                            _stricmp(vdesc, real) != 0) continue;
                        sp_reg_set_str(vpath, "DriverDesc", real);
                    }
                }
                sp_reg_free_list(vids, vc);
            }
        }
        sp_log(SP_LOG_OK, "gpu %s: \"%s\" -> \"%s\"", subs[i], desc, real);
        ++fixed_any;
    }
    sp_reg_free_list(subs, count);

    if (!fixed_any) {
        sp_log(SP_LOG_WARN, "gpu: nothing repaired");
        return 0;
    }
    if (!c->dry_run) sp_restart_device(&GUID_DEVCLASS_DISPLAY, NULL, 4000);
    return 1;
}

int sp_gpu_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_GPU);
    unsigned spoofed = 0, original = 0, changed = 0;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) { sp_log(SP_LOG_WARN, "gpu: no journal to verify"); return 0; }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        unsigned char* live = NULL;
        DWORD livelen = 0, livetype = 0;
        if (kind != SP_JK_REG) continue;
        strcpy_s(full, sizeof full, name);
        if (!sp_journal_parts(full, &path, &val)) continue;
        if (!sp_reg_get(path, val, &livetype, &live, &livelen)) {
            if (absent) ++original; else ++changed;
            continue;
        }
        if (livelen == newlen && memcmp(live, newv, newlen) == 0) ++spoofed;
        else if (livelen == oldlen && oldlen && memcmp(live, oldv, oldlen) == 0) ++original;
        else ++changed;
        free(live);
    }
    sp_journal_close(j);
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "gpu: SPOOFED=%u ORIGINAL=%u CHANGED=%u", spoofed, original, changed);
    return (int)(original + changed);
}

/* Read-only preflight report.  The display name is spoofed but the adapter's
 * PCI VendorId/DeviceId is read straight from the device and cannot be changed
 * without a kernel hook.  MatchingDeviceId still carries the real IDs. */
int sp_gpu_residual_report(void) {
    char** subs = NULL;
    unsigned count = 0, i, found = 0;

    if (!sp_reg_enum_subkeys(GPU_CLASS_KEY, &subs, &count) || !count) {
        sp_reg_free_list(subs, count);
        sp_log(SP_LOG_INFO, "residual: no display class entries");
        return 0;
    }
    for (i = 0; i < count; ++i) {
        char path[512], desc[256] = "", match[256] = "", chip[256] = "";
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", GPU_CLASS_KEY, subs[i]);
        if (!sp_reg_get_str(path, "DriverDesc", desc, sizeof desc) || !desc[0])
            continue;
        sp_reg_get_str(path, "MatchingDeviceId", match, sizeof match);
        sp_reg_get_str(path, "HardwareInformation.ChipType", chip, sizeof chip);
        sp_log(SP_LOG_WARN,
               "residual: display %s desc=\"%s\" pci=\"%s\" chip=\"%s\" "
               "(PCI ids are read from the device)",
               subs[i], desc, match, chip);
        ++found;
    }
    sp_reg_free_list(subs, count);
    if (!found) sp_log(SP_LOG_INFO, "residual: no display adapter found");
    return (int)found;
}

/* ---- G6: NVIDIA 16-byte GPU UUID --------------------------------------- *
 *
 * NVML/NVAPI expose the card as "GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".
 * The string is derived from a 16-byte binary UUID that nvlddmkm keeps for
 * the life of the adapter; it is a per-card identifier that survives a disk
 * swap and every registry vector, so EAC can use it exactly like the disk
 * serial.  The value is found at runtime: NVML is asked for the current UUID,
 * and the same 16 bytes are patched wherever the driver keeps them through
 * the existing cached-identity pool sweep (OP_DISK_RAM).  No nvlddmkm offset
 * is hardcoded.
 *
 * This is a volatile patch: it lives in pool memory as long as nvlddmkm does,
 * so it is journaled for restore but reapplied on every apply.
 */

typedef int  (*NV_INIT)(void);
typedef int  (*NV_SHUT)(void);
typedef int  (*NV_COUNT)(unsigned*);
typedef int  (*NV_HANDLE)(unsigned, void**);
typedef int  (*NV_UUID)(void*, char*, unsigned);

static int gpu_uuid_from_text(const char* s, unsigned char out[16]) {
    unsigned char hex[32];
    unsigned n = 0;
    if (!s) return 0;
    while (*s && n < 32) {
        char c = *s++;
        unsigned v;
        if (c >= '0' && c <= '9') v = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (unsigned)(c - 'A' + 10);
        else continue;                       /* '-', "GPU", whitespace */
        hex[n++] = (unsigned char)v;
    }
    if (n != 32) return 0;
    {
        unsigned i;
        for (i = 0; i < 16; ++i)
            out[i] = (unsigned char)((hex[i * 2] << 4) | hex[i * 2 + 1]);
    }
    return 1;
}

/* "GPU-" + 32 hex + 4 dashes = 40 characters, 41 with the terminator. */
#define GPU_UUID_TEXT 48
static void gpu_uuid_to_text(const unsigned char b[16],
                             char out[GPU_UUID_TEXT]) {
    sprintf_s(out, GPU_UUID_TEXT,
              "GPU-%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
              "%02x%02x%02x%02x%02x%02x",
              b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
              b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* GUID struct order (Data1/2/3 little-endian), the other encoding the driver
 * may keep.  The text form is big-endian; patching only one missed the value
 * on a cold boot. */
static void gpu_uuid_le16(const unsigned char in[16], unsigned char out[16]) {
    out[0] = in[3]; out[1] = in[2]; out[2] = in[1]; out[3] = in[0];
    out[4] = in[5]; out[5] = in[4];
    out[6] = in[7]; out[7] = in[6];
    memcpy(out + 8, in + 8, 8);
}

/* Ask NVML first; it is the same library the game and nvidia-smi use, and it
 * returns the string the driver currently holds (so a patched driver is
 * visible immediately).  Falls back to nvidia-smi when nvml.dll is missing. */
static int gpu_uuid_query(char out[64]) {
    HMODULE dll = LoadLibraryA("nvml.dll");
    NV_INIT init = NULL;
    NV_SHUT shut = NULL;
    NV_COUNT count = NULL;
    NV_HANDLE handle = NULL;
    NV_UUID uuid = NULL;
    int ok = 0;

    if (out) out[0] = 0;
    if (dll) {
        init = (NV_INIT)(void*)GetProcAddress(dll, "nvmlInit_v2");
        if (!init) init = (NV_INIT)(void*)GetProcAddress(dll, "nvmlInit");
        shut = (NV_SHUT)(void*)GetProcAddress(dll, "nvmlShutdown");
        count = (NV_COUNT)(void*)GetProcAddress(dll, "nvmlDeviceGetCount_v2");
        if (!count) count = (NV_COUNT)(void*)GetProcAddress(dll,
                                                        "nvmlDeviceGetCount");
        handle = (NV_HANDLE)(void*)GetProcAddress(dll,
                                        "nvmlDeviceGetHandleByIndex_v2");
        if (!handle) handle = (NV_HANDLE)(void*)GetProcAddress(dll,
                                        "nvmlDeviceGetHandleByIndex");
        uuid = (NV_UUID)(void*)GetProcAddress(dll, "nvmlDeviceGetUUID");
        if (init && shut && count && handle && uuid && init() == 0) {
            unsigned n = 0;
            if (count(&n) == 0 && n > 0) {
                void* dev = NULL;
                if (handle(0, &dev) == 0 && dev &&
                    uuid(dev, out, 64) == 0 && out[0])
                    ok = 1;
            }
            shut();
        }
        FreeLibrary(dll);
    }
    if (!ok) {
        FILE* p = _popen("nvidia-smi --query-gpu=uuid --format=csv,noheader",
                         "r");
        if (p) {
            if (fgets(out, 64, p)) {
                size_t l = strlen(out);
                while (l && (out[l - 1] == '\n' || out[l - 1] == '\r'))
                    out[--l] = 0;
                ok = out[0] != 0;
            }
            _pclose(p);
        }
    }
    return ok;
}

void sp_gpu_uuid_scan(void) {
    char txt[64];
    if (!gpu_uuid_query(txt)) {
        sp_log(SP_LOG_INFO,
               "gpu-uuid: NVML and nvidia-smi are unavailable; no UUID to read");
        return;
    }
    sp_log(SP_LOG_INFO, "gpu-uuid: %s", txt);
}

/* Two passes cover both places the value can live: the nvlddmkm image (found
 * by content, no RVA) and the cached copies in kernel pool.  Each returns its
 * own hit count; the total is what the caller reports. */
static int gpu_uuid_sweep(const unsigned char* oldb, const unsigned char* newb,
                          const char* oldtxt, const char* newtxt,
                          SP_REP* rep) {
    SP_GPU_HDR h;
    SP_REP img, pool;
    SP_RULE* rule;
    SP_VEC* v;
    int a = 0, b = 0;
    size_t tl = 0;

    memset(rep, 0, sizeof *rep);
    memset(&h, 0, sizeof h);
    h.enable = 1;
    /* Ask the kernel to install/keep the \\.\NvAdminDevice control hook.  The
     * UUID is not guaranteed to be present in the image or pool copies, so
     * the reply rewrite is the vector that works on every boot; the sweep is
     * best-effort persistence. */
    h.reserved[0] = sp_gpu_mode;
    memcpy(h.old16, oldb, 16);
    memcpy(h.new16, newb, 16);
    if (oldtxt && newtxt && (tl = strlen(oldtxt)) == strlen(newtxt) &&
        tl > 0 && tl < 48) {
        h.txtlen = (uint32_t)tl;
        memcpy(h.oldtxt, oldtxt, tl);
        memcpy(h.newtxt, newtxt, tl);
    }
    memset(&img, 0, sizeof img);
    a = sp_chan_gpu_uuid(&h, &img, 30000);

    rule = (SP_RULE*)calloc(1, sizeof *rule);
    if (rule) {
        rule->index = 0xFFFFFFFFu;
        /* Bit 31 selects the GPU sweep on the kernel side: a much larger pool
         * budget and no storage-stack walk.  Bit 0 carries the disk
         * vector flags, so it must not be reused here. */
        rule->flags = 0x80000000u;
        v = &rule->vec[0];
        v->len = 16;
        v->tag = 0x47505531u;             /* 'GPU1' */
        memcpy(v->old, oldb, 16);
        memcpy(v->newb, newb, 16);
        rule->vec_count = 1;
        if (h.txtlen) {
            v = &rule->vec[1];
            v->len = h.txtlen;
            v->tag = 0x47505532u;         /* 'GPU2' */
            memcpy(v->old, oldtxt, h.txtlen);
            memcpy(v->newb, newtxt, h.txtlen);
            rule->vec_count = 2;
        }
        v = &rule->vec[rule->vec_count];
        v->len = 16;
        v->tag = 0x47505533u;             /* 'GPU3' */
        gpu_uuid_le16(oldb, v->old);
        gpu_uuid_le16(newb, v->newb);
        ++rule->vec_count;
        memset(&pool, 0, sizeof pool);
        b = sp_chan_disk_ram(rule, 1, &pool, 20000);
        free(rule);
    }

    rep->hits = (a ? img.hits : 0) + (b ? pool.hits : 0);
    rep->blocks = (a ? img.blocks : 0) + (b ? pool.blocks : 0);
    rep->done = (a && img.status >= 0 && (img.reserved & 3u)) ? 1u : 0u;
    /* Bytes examined: the image channel reports the module size in length and
     * its base VA in physical; the pool channel reports bytes scanned in
     * physical.  Keep the diagnostic meaningful across both. */
    rep->physical = (uint64_t)(a ? img.length : 0) +
                    (uint64_t)(b ? pool.physical : 0);
    /* Prefer the pool channel's status when it did answer: the image scan of
     * nvlddmkm is the one that usually returns "not present" on a fresh boot,
     * while the pool pass reports whether the sweep itself ran. */
    rep->stage = (rep->hits || rep->done)
                     ? SP_ST_GPU_OK
                     : (b ? pool.stage : img.stage);
    rep->length = (uint32_t)rep->hits;
    if (!rep->hits && !rep->done) {
        /* The merged reply hides which half failed; keep the per-channel
         * numbers in the log so the next run can tell "driver not found" from
         * "sweep ran but never saw the bytes" and "hit but write refused". */
        sp_log(SP_LOG_DEBUG,
               "gpu-uuid: sweep detail img(ch=%d stage=0x%02X hits=%llu "
               "bytes=%llu hook=%llu) pool(ch=%d stage=0x%02X hits=%llu "
               "bytes=%llu ranges=%llu skip=%u ro_write=%u)",
               a, img.stage, (unsigned long long)img.hits,
               (unsigned long long)img.length,
               (unsigned long long)(img.reserved & 3u),
               b, pool.stage, (unsigned long long)pool.hits,
               (unsigned long long)pool.physical,
               (unsigned long long)pool.blocks,
               pool.reserved, pool.done);
        return 0;
    }
    return 1;
}

int sp_gpu_uuid_apply(SP_CTX* c, int restore) {
    char live[64] = "";
    unsigned char real[16], fake[16];
    char realtxt[GPU_UUID_TEXT] = "", faketxt[GPU_UUID_TEXT] = "";
    SP_REP rep;

    if (restore) {
        sp_journal* j = sp_journal_open(JV_GPUUUID);
        unsigned kind;
        char* name;
        DWORD type, oldlen, newlen;
        unsigned char *oldv, *newv;
        int absent;
        int done = 0;
        if (!j) {
            sp_log(SP_LOG_INFO, "gpu-uuid: no journal to restore");
            return 1;
        }
        while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                              &newv, &newlen)) {
            unsigned char ob[16], nb[16];
            char ot[GPU_UUID_TEXT], nt[GPU_UUID_TEXT];
            if (kind != SP_JK_BLOB || oldlen < 16 + GPU_UUID_TEXT ||
                newlen < 16 + GPU_UUID_TEXT)
                continue;
            memcpy(ob, oldv, 16);
            memcpy(nb, newv, 16);
            memcpy(ot, oldv + 16, GPU_UUID_TEXT);
            memcpy(nt, newv + 16, GPU_UUID_TEXT);
            ot[GPU_UUID_TEXT - 1] = nt[GPU_UUID_TEXT - 1] = 0;
            if (sp_driver_ready() &&
                gpu_uuid_sweep(nb, ob, nt, ot, &rep)) {
                ++done;
            }
        }
        sp_journal_close(j);
        sp_journal_remove(JV_GPUUUID);
        sp_log(done ? SP_LOG_OK : SP_LOG_WARN,
               "gpu-uuid: %d cached UUID copy set(s) restored%s", done,
               done ? "" : " (reboot clears any remaining copy)");
        return 1;
    }

    if (c->no_gpu_uuid) {
        sp_log(SP_LOG_INFO, "gpu-uuid: skipped by --no-gpu-uuid");
        return 1;
    }
    if (!gpu_uuid_query(live)) {
        sp_log(SP_LOG_WARN,
               "gpu-uuid: no NVIDIA UUID source (NVML/nvidia-smi); skipped");
        return 1;
    }
    if (!gpu_uuid_from_text(live, real)) {
        sp_log(SP_LOG_WARN, "gpu-uuid: could not parse \"%s\"; skipped", live);
        return 1;
    }
    if (c->dry_run) {
        sp_log(SP_LOG_INFO, "gpu-uuid: would patch %s in kernel pool", live);
        return 1;
    }
    if (!c->kernel || c->no_driver) {
        sp_log(SP_LOG_WARN,
               "gpu-uuid: cached UUID is kernel pool memory; vector needs the "
               "kernel image, skipped in registry-only mode");
        return 1;
    }
    if (!c->no_ram && !sp_driver_ready()) {
        sp_log(SP_LOG_ERR,
               "gpu-uuid: kernel image is not answering; UUID is not spoofed");
        return 0;
    }
    if (c->no_ram) {
        sp_log(SP_LOG_INFO, "gpu-uuid: skipped by --no-ram");
        return 1;
    }

    sp_id_reset("gpu-uuid");
    sp_id_bytes(fake, 16);
    /* Keep the version/variant nibbles a real UUID carries, so the value does
     * not stand out as synthetic. */
    fake[6] = (unsigned char)((fake[6] & 0x0F) | 0x40);
    fake[8] = (unsigned char)((fake[8] & 0x3F) | 0x80);
    gpu_uuid_to_text(real, realtxt);
    gpu_uuid_to_text(fake, faketxt);

    memset(&rep, 0, sizeof rep);
    if (!gpu_uuid_sweep(real, fake, realtxt, faketxt, &rep)) {
        /* On a cold boot nvlddmkm may materialise the UUID only after the
         * first client query.  NVML's init is that query; give it a moment
         * and sweep once more before giving up. */
        Sleep(500);
        if (gpu_uuid_query(live) && gpu_uuid_from_text(live, real))
            gpu_uuid_to_text(real, realtxt);
        memset(&rep, 0, sizeof rep);
        if (!gpu_uuid_sweep(real, fake, realtxt, faketxt, &rep)) {
            sp_log(SP_LOG_ERR,
                   "gpu-uuid: UUID not present in nvlddmkm image or pool and "
                   "the \\\\.\\NvAdminDevice control hook could not be armed "
                   "(stage 0x%02X, hits=%llu scanned=%llu ranges=%llu); "
                   "vector is not spoofed", rep.stage,
                   (unsigned long long)rep.hits,
                   (unsigned long long)rep.physical,
                   (unsigned long long)rep.blocks);
            return 0;
        }
    }
    {
        sp_journal* j = sp_journal_begin(JV_GPUUUID);
        unsigned char rec_old[16 + GPU_UUID_TEXT], rec_new[16 + GPU_UUID_TEXT];
        memset(rec_old, 0, sizeof rec_old);
        memset(rec_new, 0, sizeof rec_new);
        memcpy(rec_old, real, 16);
        memcpy(rec_new, fake, 16);
        memcpy(rec_old + 16, realtxt, GPU_UUID_TEXT);
        memcpy(rec_new + 16, faketxt, GPU_UUID_TEXT);
        if (!j || !sp_journal_blob(j, "gpu-uuid", rec_old, sizeof rec_old,
                                   rec_new, sizeof rec_new) ||
            !sp_journal_commit(j)) {
            if (j) sp_journal_abort(j);
            sp_log(SP_LOG_ERR, "gpu-uuid: journal write failed");
            return 0;
        }
    }
    sp_log(SP_LOG_OK,
           "gpu-uuid: %s -> %s (control hook=%u, pool copies=%llu)",
           realtxt, faketxt, (unsigned)rep.done,
           (unsigned long long)rep.hits);
    /* The hit count only says that some copy was written.  The query path is
     * the authority: ask NVML again (fresh load, fresh driver escape) and see
     * whether it now returns the replacement.  This separates "found and
     * patched dead copies" from "patched the canonical value". */
    {
        char after[64];
        unsigned char got[16];
        after[0] = 0;
        if (!gpu_uuid_query(after) || !gpu_uuid_from_text(after, got)) {
            sp_log(SP_LOG_WARN,
                   "gpu-uuid: NVML unavailable after the patch; the query path "
                   "could not be confirmed");
        } else if (memcmp(got, fake, 16) == 0) {
            sp_log(SP_LOG_INFO, "gpu-uuid: NVML now reports %s", after);
        } else {
            sp_log(SP_LOG_WARN,
                   "gpu-uuid: %llu copy(ies) patched but NVML still reports %s "
                   "(the canonical copy was not among them)",
                   (unsigned long long)rep.hits, after);
        }
    }
    return 1;
}

int sp_gpu_uuid_verify(SP_CTX* c) {
    char live[64];
    unsigned char real[16], fake[16];
    char faketxt[GPU_UUID_TEXT];
    (void)c;
    if (!gpu_uuid_query(live)) {
        sp_log(SP_LOG_WARN, "gpu-uuid: NVML unavailable; cannot verify");
        return 1;
    }
    if (!gpu_uuid_from_text(live, real)) {
        sp_log(SP_LOG_WARN, "gpu-uuid: unparsable value \"%s\"", live);
        return 1;
    }
    sp_id_reset("gpu-uuid");
    sp_id_bytes(fake, 16);
    fake[6] = (unsigned char)((fake[6] & 0x0F) | 0x40);
    fake[8] = (unsigned char)((fake[8] & 0x3F) | 0x80);
    gpu_uuid_to_text(fake, faketxt);
    if (memcmp(real, fake, 16) == 0) {
        sp_log(SP_LOG_OK, "gpu-uuid: SPOOFED (%s)", live);
        return 0;
    }
    sp_log(SP_LOG_WARN, "gpu-uuid: ORIGINAL/CHANGED (%s)", live);
    return 1;
}

/* The acceptance tool, not just the NVML entry point: `nvidia-smi -q` prints
 * the UUID line the game's tooling and support scripts read.  Only the UUID
 * line is logged; the full query is long. */
static int gpu_smi_uuid(char out[64]) {
    FILE* p;
    char line[512];
    int found = 0;
    if (out) out[0] = 0;
    p = _popen("nvidia-smi -q 2>&1", "r");
    if (!p) return 0;
    while (fgets(line, sizeof line, p)) {
        char* s;
        size_t l;
        if (!strstr(line, "GPU UUID")) continue;
        l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r'))
            line[--l] = 0;
        sp_log(SP_LOG_INFO, "nvidia-smi: %s", line);
        s = strrchr(line, ':');
        if (!s) continue;
        ++s;
        while (*s == ' ' || *s == '\t') ++s;
        if (strncmp(s, "GPU-", 4) != 0) continue;
        if (!found) {
            size_t n = strlen(s);
            if (n > 63) n = 63;
            memcpy(out, s, n);
            out[n] = 0;
            found = 1;
        }
    }
    _pclose(p);
    return found;
}

/* Isolation test for the control-hook vector.  Arms only the GPU UUID pair
 * (no registry/disk work), asks NVML for the value, then swaps the pair back
 * so the original UUID is visible again.  The reverse arm leaves the hook
 * installed but inert for the original value; the next apply re-arms it with
 * the real pair.  This is what `gpuuid` runs on the target before C10. */
int sp_gpu_uuid_probe(void) {
    char live[64] = "", after[64] = "";
    unsigned char real[16], fake[16], got[16];
    char realtxt[GPU_UUID_TEXT] = "", faketxt[GPU_UUID_TEXT] = "";
    SP_GPU_HDR h;
    SP_REP rep;
    size_t tl;
    int ok = 0;

    if (!sp_driver_ready()) {
        sp_log(SP_LOG_ERR, "gpu-uuid: kernel image is not answering");
        return 0;
    }
    if (!gpu_uuid_query(live) || !gpu_uuid_from_text(live, real)) {
        sp_log(SP_LOG_ERR, "gpu-uuid: no parsable NVIDIA UUID");
        return 0;
    }
    sp_id_reset("gpu-uuid");
    sp_id_bytes(fake, 16);
    fake[6] = (unsigned char)((fake[6] & 0x0F) | 0x40);
    fake[8] = (unsigned char)((fake[8] & 0x3F) | 0x80);
    gpu_uuid_to_text(real, realtxt);
    gpu_uuid_to_text(fake, faketxt);
    tl = strlen(realtxt);

    memset(&h, 0, sizeof h);
    h.enable = 1;
    h.reserved[0] = sp_gpu_mode;
    memcpy(h.old16, real, 16);
    memcpy(h.new16, fake, 16);
    h.txtlen = (uint32_t)tl;
    memcpy(h.oldtxt, realtxt, tl);
    memcpy(h.newtxt, faketxt, tl);
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_gpu_uuid(&h, &rep, 30000) || rep.status < 0) {
        sp_log(SP_LOG_ERR, "gpu-uuid: arm failed (stage 0x%02X, status 0x%08X)",
               rep.stage, (unsigned)rep.status);
        return 0;
    }
    sp_log(SP_LOG_INFO,
           "gpu-uuid: armed irp=%u esc=%u hits=%llu stage=0x%02X done=%u",
           (unsigned)(rep.reserved & 1u),
           (unsigned)((rep.reserved >> 1) & 1u),
           (unsigned long long)rep.hits, rep.stage, rep.done);

    Sleep(100);
    if (!gpu_uuid_query(after) || !gpu_uuid_from_text(after, got)) {
        sp_log(SP_LOG_WARN, "gpu-uuid: NVML did not answer after arm");
    } else if (memcmp(got, fake, 16) == 0) {
        sp_log(SP_LOG_OK, "gpu-uuid: control path returns %s", after);
        ok = 1;
    } else {
        sp_log(SP_LOG_WARN,
               "gpu-uuid: control path still returns %s (expected %s)", after,
               faketxt);
    }
    {
        char smi[64] = "";
        unsigned char sgot[16];
        int smi_ok = 0;
        if (gpu_smi_uuid(smi) && gpu_uuid_from_text(smi, sgot)) {
            smi_ok = memcmp(sgot, fake, 16) == 0;
            sp_log(smi_ok ? SP_LOG_OK : SP_LOG_WARN,
                   "gpu-uuid: nvidia-smi reports %s%s", smi,
                   smi_ok ? "" : " (expected the replacement)");
        } else {
            sp_log(SP_LOG_WARN, "gpu-uuid: nvidia-smi UUID line not found");
        }
        /* The tool the acceptance check reads is the authority here; the
         * NVML answer above only shows that the same query path is patched. */
        ok = smi_ok;
    }

    /* Put the original pair back.  A failure here is reported but does not
     * invalidate the forward result; reboot removes the hook anyway. */
    memset(&h, 0, sizeof h);
    h.enable = 1;
    h.reserved[0] = sp_gpu_mode;
    memcpy(h.old16, fake, 16);
    memcpy(h.new16, real, 16);
    h.txtlen = (uint32_t)tl;
    memcpy(h.oldtxt, faketxt, tl);
    memcpy(h.newtxt, realtxt, tl);
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_gpu_uuid(&h, &rep, 30000) || rep.status < 0)
        sp_log(SP_LOG_WARN, "gpu-uuid: reverse arm failed (stage 0x%02X)",
               rep.stage);
    Sleep(100);
    if (gpu_uuid_query(after) && gpu_uuid_from_text(after, got))
        sp_log(SP_LOG_INFO, "gpu-uuid: query path now returns %s", after);
    return ok;
}
