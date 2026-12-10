/* spoof.h - shared definitions for the RR hardware-identity spoofer.
 *
 * Kernel-level build.  The default mode loads driver\spoof_drv.sys through the
 * byovd stage so the disk IOCTL, the physical SMBIOS table and the TPM reply
 * agree with the registry view.  A registry-only fallback remains available
 * with --no-driver for machines that cannot load the image.
 *
 * Identity vectors:
 *   disk      - PnP cache model strings (IOCTL serial needs a driver)
 *   firmware  - SMBIOS strings written to the mssmbios registry cache
 *   biosreg   - HKLM\HARDWARE\DESCRIPTION\System\BIOS mirror
 *   nic       - MAC, through the adapter's NetworkAddress value + restart
 *   gpu       - class-key strings and PnP properties (opt-in)
 *   monitor   - EDID override blocks + display restart
 *   winid     - MachineGuid, ProductId, SQM id, install timestamps
 *   volume    - NTFS volume serial in the boot sector
 *   tpm       - cached firmware version and endorsement public key
 *   extra     - HwProfileGuid, BuildGUID, SusClientId, InstallationID
 *   traces    - game analytics/crash files that cache old device ids
 *   hostname  - Windows computer name
 */
#ifndef RR_SPOOF_H
#define RR_SPOOF_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>

#define SPOOF_VERSION "2.2-kernel"

/* Vector bits.  The GUI and CLI use the same masks. */
#define VEC_DISK        0x0001u
#define VEC_FIRMWARE    0x0002u
#define VEC_BIOSREG     0x0004u
#define VEC_NIC         0x0008u
#define VEC_GPU         0x0010u
#define VEC_MONITOR     0x0020u
#define VEC_WINID       0x0040u
#define VEC_VOLUME      0x0080u
#define VEC_MACHINE_SID 0x0100u
#define VEC_TPM         0x0200u
#define VEC_EXTRA       0x0400u
#define VEC_TRACES      0x0800u
#define VEC_HOSTNAME    0x1000u
#define VEC_GAMEIDS     0x2000u
#define VEC_GPT         0x4000u
#define VEC_PNP         0x8000u
#define VEC_EFI         0x10000u   /* EAC OfflineUniqueIDRandomSeed (G4) */
#define VEC_BOOT        0x20000u   /* Boot0000 HD() partition GUID (G5)  */
#define VEC_ACPI        0x40000u   /* ACPI OEM ID / OEM table ID (G7)    */
#define VEC_GPU_UUID    0x80000u   /* NVIDIA 16-byte GPU UUID (G6)       */
#define VEC_ALL         0xFFFFFu

/* Consistency-safe profile: only vectors whose spoofed value is also what the
 * OS/device reports, so no registry-vs-hardware mismatch exists for an
 * anti-cheat to cross-check.  The raw HWID stays real; see `consistency`. */
#define VEC_STEALTH     (VEC_NIC | VEC_WINID | VEC_VOLUME | VEC_EXTRA | \
                         VEC_TRACES | VEC_GAMEIDS | VEC_HOSTNAME | VEC_EFI)

/* Journal vectors are numbered, one journal per vector. */
#define JV_DISK    1u
#define JV_SMBIOS  2u
#define JV_BIOSREG 3u
#define JV_NIC     4u
#define JV_GPU     5u
#define JV_MONITOR 6u
#define JV_WINID   7u
#define JV_VOLUME  8u
#define JV_MSID    9u
#define JV_TPM     10u
#define JV_EXTRA   11u
#define JV_TRACES  12u
#define JV_HOSTNAME 13u
#define JV_GPT     14u
#define JV_PNP     15u
#define JV_EFI     16u
#define JV_BOOT    17u
#define JV_ACPI    18u
#define JV_GPUUUID 19u

#define SP_MAX_DISKS       16
#define SP_MAX_PATCHES     192
#define SP_PATCH_OLD       64
#define SP_PATCH_NEW       64
#define SP_RULE_STR        96
#define SP_VEC_MAX         24
#define SP_VEC_BYTES       64

/* Channel.  The name is encoded so it does not appear as a plain string in
 * either image; the driver decodes the same bytes with XOR 0xA7. */
#define SP_CHANNEL_BYTES   0x40000u
#define SP_OFF_REQ         0x0000u
#define SP_OFF_REP         0x0040u
#define SP_OFF_GEN         0x0080u
#define SP_OFF_DIAG        0x0088u
#define SP_OFF_DATA        0x1000u
#define SP_DUMP_OFF        0x800u    /* last disk reply blob, inside DATA */
#define SP_NVSTAT_OFF      0x2000u   /* NV control-hook diagnostics, inside DATA */
#define SP_DATA_MAX        (SP_CHANNEL_BYTES - SP_OFF_DATA)

#define SP_OP_PING         0x00u
#define SP_OP_SMBIOS       0x01u
#define SP_OP_DISK         0x02u
#define SP_OP_TPM          0x03u
#define SP_OP_STAT         0x04u
#define SP_OP_UNLOAD       0x05u
#define SP_OP_DISK_RAM     0x06u   /* patch cached disk identity in kernel RAM */
#define SP_OP_EFI          0x07u   /* G5: arm/remove the Boot0000 detour       */
#define SP_OP_ACPI         0x08u   /* G7: rewrite ACPI OEM ids, checksum fixup */
#define SP_OP_GPUUUID      0x09u   /* G6: patch nvlddmkm's 16-byte GPU UUID    */
#define SP_OP_HV           0x0Au   /* B1: AMD SVM probe / sandbox self-test    */
#define SP_OP_STOP         0xFEu

#define SP_WIRE_KEY        0x5A5A5A6Bu
/* Driver/user protocol revision, carried back in SP_REP.reserved on PING.  An
 * instance that answers but reports anything else predates this build and must
 * be replaced by a reboot (a second mapped image is not attempted).  The value
 * lives in spoof_proto.h, which the driver includes too, so the two sides can
 * never drift. */
#include "spoof_proto.h"
#define SP_PROTO           SPOOF_WIRE_PROTO
/* The driver compares the decoded constants; the magic is an ID, not a
 * secret.  Keep these equal to req_magic()/rep_magic() in spoof_drv.c. */
#define SP_REQ_MAGIC       0x32505253u   /* 'SRP2' */
#define SP_REP_MAGIC       0x32505252u   /* 'RRP2' */

/* Stage markers returned in SP_REP.stage. */
#define SP_ST_PING         0x50u
#define SP_ST_SMBIOS_OK    0x60u
#define SP_ST_SMBIOS_NOPAT 0x61u   /* ntoskrnl pattern not found          */
#define SP_ST_SMBIOS_NOMAP 0x62u   /* MmMapIoSpace failed                 */
#define SP_ST_SMBIOS_DRIFT 0x63u   /* guard bytes changed since scan      */
#define SP_ST_DISK_OK      0x70u
#define SP_ST_DISK_NODRV   0x71u   /* \\Device\\Harddisk0\\DR0 missing    */
#define SP_ST_DISK_NOADM   0x72u   /* caller token is not elevated        */
#define SP_ST_DISK_RAM_OK  0x73u   /* cached identity patched in kernel RAM */
#define SP_ST_DISK_RAM_NONE 0x74u  /* no storage cache found to patch     */
#define SP_ST_TPM_OK       0x80u
#define SP_ST_TPM_NODRV    0x81u   /* \\??\\TPM device not found          */
#define SP_ST_TPM_NOADM    0x82u   /* caller token is not elevated        */
#define SP_ST_UNLOAD_OK    0x90u
#define SP_ST_UNLOAD_NODRV 0x91u   /* \\Driver\\<service> not found       */
#define SP_ST_UNLOAD_FAIL  0x92u   /* NtUnloadDriver rejected the request */
#define SP_ST_UNLOAD_STUCK 0x93u   /* call accepted, \\Driver still named */
#define SP_ST_UNLOAD_BUSY  0x94u   /* device referenced, unload deferred  */
#define SP_ST_EFI_OK       0xA0u
#define SP_ST_EFI_NOP      0xA1u   /* Nt implementation or prologue not found */
#define SP_ST_EFI_NOMAP    0xA2u   /* physical alias of the text page failed  */
#define SP_ST_EFI_DRIFT    0xA3u   /* prologue changed since the scan         */
#define SP_ST_ACPI_OK      0xB0u
#define SP_ST_ACPI_NOP     0xB1u   /* none of the requested tables located    */
#define SP_ST_ACPI_DRIFT   0xB2u   /* header guard no longer matches          */
#define SP_ST_GPU_OK       0xC0u
#define SP_ST_GPU_NODRV    0xC1u   /* \Driver\nvlddmkm not found              */
#define SP_ST_GPU_NONE     0xC2u   /* UUID not found in the driver image      */
#define SP_ST_BAD         0x52u

#pragma pack(push, 1)
typedef struct {
    uint32_t magic, seq, op;
    uint32_t pid;
    uint32_t a0, a1;
    uint64_t a, b;
} SP_REQ;

typedef struct {
    uint32_t magic, seq;
    int32_t  status;
    uint32_t stage;
    uint64_t hits;       /* patches applied / IRPs rewritten               */
    uint64_t blocks;     /* guard mismatches, skipped patches              */
    uint64_t physical;   /* SMBIOS table physical address, when known      */
    uint32_t length;     /* table length, when known                       */
    uint32_t reserved;
    uint32_t done;       /* disk: completion routine invocations           */
} SP_REP;

/* Diagnostic block the driver publishes next to the reply (SP_OFF_DIAG).
 * It is written before every reply; only the EFI / ACPI fields are meaningful
 * for those operations, and only when the matching vector ran.  The raw buffer
 * dump is what the Boot0000 rewrite saw, so a layout assumption that does not
 * hold on this firmware is visible instead of silent. */
typedef struct {
    uint32_t efi_seen;       /* hook entries while armed, any variable       */
    uint32_t efi_named;      /* entries whose name was Boot0000              */
    uint32_t efi_rsn;        /* 0 ok, 3 guid, 4 addr, 5 bytes not found      */
    uint32_t efi_len;        /* length value the query reported              */
    uint32_t efi_off;        /* offset of the first match, 0xFFFFFFFF = none */
    uint32_t efi_n;          /* replacements made in the last named pass     */
    uint8_t  efi_buf[0x40];  /* raw variable data before the rewrite         */
    uint8_t  efi_name[0x28]; /* UNICODE_STRING (16) + first 24 chars          */
    uint32_t acpi_used;      /* length the detour was told about             */
    uint32_t acpi_tl;        /* table length from the header                 */
    uint32_t acpi_sig;       /* first four bytes of the matching table       */
    uint32_t acpi_sum;       /* 8-bit checksum sum of that table             */
    uint32_t acpi_flags;     /* 1 sig, 2 len ok, 4 old ids matched, 8 written,
                                0x100 no original, 0x200 call failed/short  */
    uint32_t acpi_off;       /* offset of the table inside the reply buffer  */
    uint32_t acpi_st;        /* last call status                            */
    uint32_t acpi_len;       /* last call buffer length                      */
    uint32_t acpi_qst;       /* selfcheck NtQuerySystemInformation status    */
    uint32_t acpi_qlen;      /* selfcheck block length                      */
    uint32_t acpi_qret;      /* selfcheck returned length                   */
    uint32_t acpi_qsig;      /* first four bytes of the returned table      */
    uint32_t nt_rva;         /* SSDT target image offset, diagnostics only   */
    uint8_t  nt_pro[8];      /* its first bytes, for the mismatch case       */
} SP_DIAG;

/* One same-length in-place SMBIOS edit.  old[] is the guard: the driver only
 * writes when the target still carries those bytes. */
typedef struct {
    uint32_t offset;
    uint32_t len;
    uint8_t  old[SP_PATCH_OLD];
    uint8_t  newb[SP_PATCH_NEW];
} SP_PATCH;

typedef struct {
    uint32_t count;
    uint32_t table_len;
    uint64_t expect0;        /* first 8 bytes of the table, for fallback   */
    uint32_t reserved[4];
} SP_SMBIOS_HDR;

/* One same-length binary/ASCII vector.  The disk paths do not all encode the
 * same identity the same way: an NVMe namespace exposes a 16-byte NGUID and an
 * 8-byte EUI64, the storage stack prints that NGUID as "eui.<32 hex>" in
 * StorageDeviceIdProperty and as "0000_0000_..." in StorageDeviceProperty,
 * ATA IDENTIFY has byte-swapped 16-bit words, and SCSI VPD 0x83 carries raw
 * NAA/EUI64 designators.  Each vector is therefore an independent old/new run
 * and the kernel replaces it wherever it appears, so every query path sees the
 * same replacement without the driver having to know which path produced the
 * buffer. */
typedef struct {
    uint32_t len;                 /* 0 = unused                                  */
    uint32_t tag;                 /* provenance tag, diagnostics only            */
    uint8_t  old[SP_VEC_BYTES];
    uint8_t  newb[SP_VEC_BYTES];
} SP_VEC;

/* Disk replacement rule.  Lengths are the exact byte lengths in the original
 * descriptor; the driver only overwrites same-length runs.  The string fields
 * use the descriptor/identify ASCII forms; vec[] carries the binary and
 * alternate ASCII forms (ATA raw, NVMe frames, NGUID/EUI64, NAA, WMI text). */
typedef struct {
    uint32_t index;               /* physical drive number, diagnostics only     */
    uint32_t flags;
    uint32_t serial_len, model_len, rev_len;
    uint8_t  old_serial[64], new_serial[64];
    uint8_t  old_model[96],  new_model[96];
    uint8_t  old_rev[32],    new_rev[32];
    uint32_t vec_count;
    SP_VEC   vec[SP_VEC_MAX];
} SP_RULE;

typedef struct {
    uint32_t count;
    uint32_t enabled;
    uint32_t reserved[6];
} SP_DISK_HDR;

/* TPM parameters.  Property values are the numeric TPM_PT_* values the wire
 * format carries big-endian; ek_type is a mask (1 = RSA-2048, 2 = ECC-P256). */
typedef struct {
    uint32_t enabled;
    uint32_t flags;          /* bit0 GetCapability, bit1 ReadPublic,
                              * bit2 fail NV_Read of the EK certificate       */
    uint32_t manufacturer;   /* TPM_PT_MANUFACTURER, e.g. 'AMD\0'          */
    uint32_t vendor1, vendor2, vendor3, vendor4;
    uint32_t fw1, fw2;       /* TPM_PT_FIRMWARE_VERSION_1/2               */
    uint32_t ek_type;        /* mask of EK key types to rewrite           */
    uint32_t reserved0;
    uint8_t  ek_modulus[256];
    uint8_t  ek_ecc_x[32];
    uint8_t  ek_ecc_y[32];
    uint32_t reserved[4];
} SP_TPM_HDR;

/* G5: arm/disarm the NtQuerySystemEnvironmentValueEx detour that rewrites
 * the Boot0000 HD() partition GUID in the returned buffer.  No firmware value
 * is written; the hook is armed by apply and removed by restore. */
typedef struct {
    uint32_t enable;            /* 1 arm, 0 remove the detour               */
    uint8_t  guid[16];          /* replacement GPT partition GUID           */
    uint8_t  old[16];           /* current GUID, read before arming         */
    uint32_t reserved[4];
} SP_EFI_HDR;

/* G7: one ACPI table header rewrite.  The host reads the table through
 * GetSystemFirmwareTable, changes OEM ID / OEM Table ID and recalculates the
 * checksum; the driver only writes the 36-byte header when oldhdr still
 * matches the physical table. */
typedef struct {
    uint8_t  sig[4];
    uint32_t len;
    uint32_t reserved;
    uint8_t  oldhdr[40];
    uint8_t  newhdr[40];
} SP_ACPI_ENT;

typedef struct {
    uint32_t count;
    uint32_t flags;             /* bit0: check only, do not write           */
    uint32_t reserved[6];
} SP_ACPI_HDR;

/* G6: replace the 16-byte NVIDIA GPU UUID inside nvlddmkm.  The host asks
 * NVML for the current value, derives a replacement and sends both the binary
 * form and the "GPU-..." text form; the driver finds them by content in the
 * module image and in pool copies, with no hardcoded offset. */
typedef struct {
    uint32_t enable;            /* 0 = reverse sweep with old/new swapped    */
    uint32_t txtlen;            /* length of oldtxt/newtxt, 0 = binary only  */
    uint8_t  old16[16];
    uint8_t  new16[16];
    char     oldtxt[48];
    char     newtxt[48];
    uint32_t reserved[4];
} SP_GPU_HDR;
#pragma pack(pop)

/* Disk identity captured from every ring-0 query path.
 *
 * The strings are what STORAGE_DEVICE_DESCRIPTOR reports; the raw fields are
 * the wire forms returned by the protocol-specific paths.  All of them are
 * captured before the replacement is generated, so the kernel rule can carry
 * the exact byte run each path produces.  len==0 means the path did not answer
 * for this drive and no vector is emitted. */
typedef struct {
    char serial[64];
    char model[96];
    char rev[32];
    char path[64];
    uint32_t bus_type;            /* STORAGE_BUS_TYPE: 11 SATA, 17 NVMe       */
    uint32_t flags;

    /* ATA IDENTIFY DEVICE words 10-19 / 23-26 / 27-46 / 108-111, exactly as
     * they appear in the little-endian reply (16-bit words byte-swapped). */
    uint32_t ata_serial_len, ata_fw_len, ata_model_len, ata_wwid_len;
    uint8_t  ata_serial[20], ata_fw[8], ata_model[40], ata_wwid[8];

    /* NVMe Identify Controller bytes 4-23 / 24-63 / 64-71. */
    uint32_t nvme_sn_len, nvme_mn_len, nvme_fr_len;
    uint8_t  nvme_sn[20], nvme_mn[40], nvme_fr[8];

    /* NVMe Identify Namespace bytes 104-119 / 120-127. */
    uint32_t nguid_len, eui64_len;
    uint8_t  nguid[16], eui64[8];

    /* SCSI INQUIRY EVPD 0x80 unit serial and EVPD 0x83 NAA designator. */
    uint32_t scsi_serial_len, naa_len;
    uint8_t  scsi_serial[64], naa[8];

    /* Text encodings the storage stack derives from NGUID / NAA and exposes
     * through StorageDeviceProperty, StorageDeviceIdProperty,
     * StorageDeviceUniqueIdProperty, WMI and the registry inquiry mirror. */
    uint32_t nguid_plain_len, nguid_group_len, wwid_ascii_len;
    char     nguid_plain[40];     /* 32 hex, no separators                    */
    char     nguid_group[48];     /* 0000_0000_... (+ trailing '.')           */
    char     wwid_ascii[24];      /* 16 hex NAA text                          */
} SP_DISK_ID;

typedef struct {
    unsigned count;
    struct {
        SP_DISK_ID oldid, newid;
    } rule[SP_MAX_DISKS];
} SP_DISK_SET;

/* Engine context.  All vector functions read the selection from here. */
typedef struct {
    unsigned vectors;
    int      force;
    int      dry_run;
    int      verbose;
    int      no_driver;   /* registry-only fallback selected by --no-driver */
    int      machine_sid;
    int      tpm_quote_key;
    int      tpm_clear;   /* apply: evict EAC persistent TPM objects (G3)  */
    char     volume[8];
    char     old_hostname[256];
    char     new_hostname[256];
    int      traces_cleaned;
    int      keep_hostname;   /* cycle: leave an already-applied hostname alone */
    int      stealth;         /* extra: skip SystemInformation and the CPU mirror */
    int      kernel;          /* load driver\spoof_drv.sys through the byovd stage */
    int      park;            /* unload the kernel image before launch           */
    int      allow_resident;  /* preflight: tolerate a staged module             */
    int      keep_progress;   /* traces: keep player_prefs/*.dat and settings    */
    int      deep_traces;     /* traces: also purge Steam userdata for the app   */
    int      new_id;          /* apply: rotate id.dat before generating ids      */
    int      no_ram;          /* apply: skip the cached-identity pool sweep      */
    int      no_hook;         /* apply: leave the disk IOCTL hook disarmed       */
    int      no_boot;         /* apply: do not arm the Boot0000 detour (G5)      */
    int      no_acpi;         /* apply: do not rewrite ACPI OEM ids (G7)         */
    int      no_gpu_uuid;     /* apply: do not patch the GPU UUID (G6)           */
    int      disk_usb;        /* disk vector: also rewrite removable USB media   */

    SP_DISK_SET disk;
    int      disk_scan_ok;

    unsigned char* smbios_old;      /* raw SMBIOS table, strings included  */
    unsigned    smbios_old_len;
    unsigned char* smbios_new;
    unsigned    smbios_new_len;
    SP_PATCH*   smbios_patch;
    unsigned    smbios_patch_count;
    int         smbios_scan_ok;

    int      errors;
} SP_CTX;

/* ---- logging ----------------------------------------------------------- */
enum { SP_LOG_INFO = 0, SP_LOG_OK, SP_LOG_WARN, SP_LOG_ERR, SP_LOG_DEBUG };
typedef void (*sp_log_fn)(void* ctx, int level, const char* text);
void sp_set_log(sp_log_fn fn, void* ctx);
void sp_log_quiet(int on);
void sp_log(int level, const char* fmt, ...);
const char* sp_vec_name(unsigned bit);

/* ---- primitives -------------------------------------------------------- */
int  sp_is_admin(void);
void sp_random(void* buf, size_t n);
uint32_t sp_rand32(void);
uint64_t sp_id_seed(void);
/* Diagnostics and dry runs must not create %ProgramData%\RRSpoof\id.dat;
 * in read-only mode an existing seed is used and a missing one stays in
 * memory only. */
void sp_id_readonly(int on);
void sp_id_reset(const char* tag);
/* Delete the persistent identity seed so the next apply derives a new
 * machine-wide fake identity.  Callers must restore first: the journals hold
 * the real originals and are independent of the seed. */
int  sp_id_rotate(void);
void sp_id_reset_bytes(const void* key, size_t n);
uint32_t sp_id32(void);
void sp_id_bytes(void* out, size_t n);
void sp_guid(char out[40]);
void sp_mac(char out[13]);
void sp_hex(const unsigned char* in, size_t n, char* out);
int  sp_parse_hex(const char* in, unsigned char* out, size_t cap);
int  sp_sha1_hex(const void* data, size_t len, char out[41]);
int  sp_mkdir(const char* path);
int  sp_exists(const char* path);
/* create=0 only builds the path; a diagnostic must not materialise
 * %ProgramData%\RRSpoof just by asking whether a journal exists. */
char* sp_progdata_path_ex(const char* name, int create);
char* sp_progdata_path(const char* name);
/* Remove %ProgramData%\RRSpoof only if it is empty (selftest cleanup). */
void sp_progdata_cleanup_empty(void);
void sp_exe_dir(char* out, size_t cap);
void sp_sleep_ms(unsigned ms);
int  sp_file_write(const char* path, const void* data, size_t n);
int  sp_file_read(const char* path, void** out, size_t* n);
void sp_rand_alnum(char* out, size_t cap, size_t n);
void sp_mutate_serial(const char* src, char* out, size_t cap);
/* Same mapping, but the tag is mixed into the stream so two SMBIOS fields with
 * an identical placeholder ("To be filled by O.E.M.") do not produce the same
 * fake serial. */
void sp_mutate_serial_tag(const char* src, const char* tag, char* out,
                          size_t cap);
void sp_mutate_model(const char* src, char* out, size_t cap);
void sp_mutate_date(const char* src, char* out, size_t cap);
void sp_fit_model(const char* src, int gpu, char* out, size_t cap);

/* ---- registry ---------------------------------------------------------- */
int  sp_reg_get(const char* path, const char* name, DWORD* type,
                unsigned char** data, DWORD* len);
int  sp_reg_get_str(const char* path, const char* name, char* out, DWORD cap);
int  sp_reg_get_dword(const char* path, const char* name, DWORD* out);
int  sp_reg_get_qword(const char* path, const char* name, uint64_t* out);
int  sp_reg_set(const char* path, const char* name, DWORD type,
                const void* data, DWORD len);
int  sp_reg_set_str(const char* path, const char* name, const char* value);
int  sp_reg_set_dword(const char* path, const char* name, DWORD value);
int  sp_reg_set_qword(const char* path, const char* name, uint64_t value);
int  sp_reg_del(const char* path, const char* name);
int  sp_reg_key_exists(const char* path);
int  sp_reg_enum_subkeys(const char* path, char*** names, unsigned* count);
void sp_reg_free_list(char** names, unsigned count);

/* Restart the WMI provider hosts so cimwin32 re-reads the registry after an
 * identity apply.  Without this the providers can keep serving boot-time
 * values to the game for the whole session. */
int  sp_refresh_wmi(void);
/* Refresh the Storage Management provider's host cache.  MSFT_PhysicalDisk
 * (Get-PhysicalDisk) is served from that cache rather than from a live
 * descriptor query, so after arming the disk hook it keeps showing the previous
 * identity until MSFT_StorageProvider.Discover runs. */
int  sp_storage_discover(void);
/* Compare the identity WMI reports with the (spoofed) firmware cache.  Any
 * mismatch is either a stale provider or a surviving original value. */
int  sp_wmi_identity_mismatch(void);
/* One property from ROOT\CIMV2, UTF-8.  Exists so the Unity id audit reads the
 * exact same provider view the game does. */
int  sp_wmi_get_str(const wchar_t* cls, const wchar_t* prop, char* out,
                    DWORD cap);
/* 1 while ROB RUN.exe or its EAC launcher is running. */
int  sp_game_running(void);

/* ---- journal ----------------------------------------------------------- */
#define SP_JK_REG  1u
#define SP_JK_BLOB 2u

typedef struct sp_journal sp_journal;
sp_journal* sp_journal_begin(unsigned vector);
int  sp_journal_reg(sp_journal* j, const char* path, const char* name,
                    DWORD type, const void* oldv, DWORD oldlen, int old_absent,
                    const void* newv, DWORD newlen);
int  sp_journal_blob(sp_journal* j, const char* tag,
                     const void* oldv, DWORD oldlen,
                     const void* newv, DWORD newlen);
int  sp_journal_commit(sp_journal* j);
void sp_journal_abort(sp_journal* j);
sp_journal* sp_journal_open(unsigned vector);
int  sp_journal_count(sp_journal* j);
int  sp_journal_next(sp_journal* j, unsigned* kind, char** name, DWORD* type,
                     unsigned char** oldv, DWORD* oldlen, int* old_absent,
                     unsigned char** newv, DWORD* newlen);
void sp_journal_close(sp_journal* j);
int  sp_journal_remove(unsigned vector);
int  sp_journal_exists(unsigned vector);
/* Returns -1 when there is no journal, -2 when at least one restore write
 * failed (journal kept), otherwise the number of settled records. */
int  sp_journal_revert(unsigned vector, int force, unsigned* drift);
int  sp_journal_verify(unsigned vector, unsigned* spoofed, unsigned* original,
                       unsigned* changed);
void sp_journal_dump(unsigned vector);
/* Split a journal record name ("path\x01value") in place. */
int  sp_journal_parts(char* full, char** path, char** value);

/* ---- persistent reboot gate ------------------------------------------- */
/* Apply writes this marker when a selected vector (volume serial, hostname)
 * cannot take effect until the next boot session.  Preflight refuses to call
 * the machine READY while the marker belongs to the running boot; the first
 * check after a reboot clears it and lets the normal vector verify decide.
 * The marker lives next to the journals and stores no identity values. */
int  sp_reboot_gate_set(const char* reason);
int  sp_reboot_gate_check(char* reason, size_t cap);
void sp_reboot_gate_clear(void);

/* ---- vector modules ---------------------------------------------------- */
int sp_disk_scan(SP_CTX* c, int verbose);
int sp_disk_apply(SP_CTX* c, int restore);
/* Re-run only the cached-identity pool sweep against the journal pairs.  The
 * storage stack allocates some of those copies lazily (the adapter serial
 * buffer appears on the first WMI query), so a sweep after the first query
 * reaches copies that did not exist during apply. */
int sp_disk_ram_refresh(SP_CTX* c);
int sp_disk_verify(SP_CTX* c);
/* Read-only preflight report: what IOCTL_STORAGE_QUERY_PROPERTY still returns. */
int sp_disk_residual_report(void);
/* Rebuild the PnP FriendlyName/Model from the IOCTL descriptor (no journal
 * needed).  Used to undo a lost-journal disk spoof. */
int sp_disk_heal(SP_CTX* c);
/* Count of PnP values that disagree with the IOCTL descriptor. */
int sp_disk_pnp_mismatch_report(void);
/* Read-only: count DEVICEMAP\Scsi values that still carry the pre-spoof serial
 * or model recorded in the disk journal (a plaintext leak the IOCTL hook does
 * not cover). */
int sp_disk_devicemap_report(void);
/* Re-apply the journal's old->new pairs to DEVICEMAP without journaling.  The
 * storage provider's discovery performs a bus rescan whose asynchronous
 * completion can re-register the LUN and overwrite the apply's registry patch;
 * the engine calls this after that window and before the consistency check.
 * Returns the number of values rewritten. */
int sp_disk_devicemap_repair(void);
/* After park unloads the image, compare the live IOCTL descriptor with the
 * replacement identity recorded in the disk journal and count drives that still
 * return the original serial/model (the cached-instance patch did not survive).
 * Read-only. */
int sp_disk_park_report(void);
/* Offline round trip for the DEVICEMAP value editors (same-length replace,
 * fixed-width Identifier/InquiryData fields, NVMe "eui." hex page). */
int sp_disk_selftest(void);
/* Read-only C1-C5 probe: print what every ring-0 path returns for each drive
 * (descriptor, StorageDeviceId/UniqueId, NVMe identify, ATA identify, SCSI
 * VPD 0x80/0x83).  Used by `diskprobe`; needs elevation for the pass-through
 * paths. */
int sp_disk_probe_report(void);
/* Read-only: build the replacement identity and byte vectors exactly as apply
 * will, then print them (no driver, no journal, no writes). */
int sp_disk_plan_report(void);
/* Re-arm the resident image from the disk journal (no registry or hardware
 * capture).  Used after a driver reload or by the logon task. */
int sp_disk_rearm(void);
/* Read-only acceptance check against the disk journal: for every journaled
 * old/new identity pair, verify that the original tokens are gone from all
 * five query paths and the replacement tokens are present.  Returns the number
 * of failures. */
int sp_disk_vector_check(void);

/* GPT disk identity (DiskGUID in the GPT header).  Opt-in: the write is
 * persistent and a failure is reported per disk. */
int sp_gpt_apply(SP_CTX* c, int restore);
int sp_gpt_verify(SP_CTX* c);
int sp_gpt_residual_report(void);
int sp_gpt_selftest(void);

/* PnP bus-reported descriptions.  Opt-in: the storage instance's
 * DEVPKEY_Device_BusReportedDeviceDesc is rewritten to the same model the disk
 * vector hands to WMI/SetupAPI, so the bus string does not survive as the one
 * real copy.  The key is ACL-protected; the write needs SeRestorePrivilege.
 * Journaled and reversible. */
int sp_pnp_apply(SP_CTX* c, int restore);
int sp_pnp_verify(SP_CTX* c);
int sp_pnp_residual_report(void);
int sp_pnp_selftest(void);

int sp_smbios_scan(SP_CTX* c, int verbose);
int sp_smbios_apply(SP_CTX* c, int restore);
int sp_smbios_verify(SP_CTX* c);
int sp_smbios_selftest(void);
/* Read-only preflight report: what the raw firmware table still exposes. */
int sp_smbios_residual_report(void);
/* 1 = mssmbios cache equals the raw table, 0 = differs (tamper signal),
 * -1 = one of the two is unreadable. */
int sp_smbios_cache_matches_firmware(void);

/* The identity strings the firmware currently exposes (already patched when
 * the physical vector ran).  The BIOS registry vector mirrors these so both
 * paths report the same machine. */
typedef struct {
    char bios_vendor[160];
    char bios_version[160];
    char bios_date[160];
    char sys_manufacturer[160];
    char sys_product[160];
    char sys_version[160];
    char sys_serial[160];
    char sys_sku[160];
    char sys_family[160];
    char uuid[40];
    char board_manufacturer[160];
    char board_product[160];
    char board_version[160];
    char board_serial[160];
} SP_FW_ID;
int sp_smbios_read_id(SP_FW_ID* out);
/* Same, but reads the physical firmware table first (ignores the spoofed
 * mssmbios cache).  This is the hardware truth heal rebuilds from. */
int sp_smbios_read_fw_id(SP_FW_ID* out);
/* Write the raw firmware blob back to the mssmbios cache. */
int sp_smbios_heal(SP_CTX* c);
int sp_biosreg_apply(SP_CTX* c, int restore);
int sp_biosreg_verify(SP_CTX* c);
/* Rebuild HKLM\HARDWARE\...\BIOS from the raw firmware table. */
int sp_biosreg_heal(SP_CTX* c);
/* Count of BIOS mirror values that disagree with the raw firmware table. */
int sp_biosreg_mismatch_report(void);

int sp_nic_apply(SP_CTX* c, int restore);
int sp_nic_verify(SP_CTX* c);

int sp_gpu_apply(SP_CTX* c, int restore);
int sp_gpu_verify(SP_CTX* c);
int sp_gpu_repair(SP_CTX* c);
/* Read-only preflight report: the adapter's real PCI VendorId/DeviceId. */
int sp_gpu_residual_report(void);

int sp_monitor_apply(SP_CTX* c, int restore);
int sp_monitor_verify(SP_CTX* c);

int sp_winid_apply(SP_CTX* c, int restore);
int sp_winid_verify(SP_CTX* c);

int sp_volume_apply(SP_CTX* c, int restore);
int sp_volume_verify(SP_CTX* c);
/* Count journaled volumes whose mounted serial still differs from the on-disk
 * one (the live value only catches up on the next mount).  No logging. */
int sp_volume_reboot_pending(void);

int sp_tpm_scan(SP_CTX* c, int verbose);
int sp_tpm_apply(SP_CTX* c, int restore);
int sp_tpm_verify(SP_CTX* c);
int sp_tpm_present(void);
/* G3: evict the EAC persistent TPM objects through TBS (TPM2_EvictControl).
 * One-way; returns 0 only when a handle the tool tried to evict refused. */
int sp_tpm_clear(SP_CTX* c);

int sp_extra_apply(SP_CTX* c, int restore);
int sp_extra_verify(SP_CTX* c);
/* Rebuild Control\SystemInformation from the raw firmware table and delete the
 * spoofed ComputerHardwareId(s) so Windows recomputes them. */
int sp_extra_heal(SP_CTX* c);
/* Rewrite ProcessorNameString in every CPU subkey from the CPUID brand. */
int sp_cpu_heal(SP_CTX* c);
/* Read-only preflight report: what CPUID still returns for this processor. */
int sp_cpu_residual_report(void);
/* 1 = registry ProcessorNameString agrees with the CPUID brand, 0 = differs,
 * -1 = one of the two is unreadable. */
int sp_cpu_registry_matches_cpuid(void);
/* Count of Control\SystemInformation strings that disagree with the raw
 * firmware table.  -1 when the firmware identity is unreadable. */
int sp_sysinfo_mismatch_report(void);

int sp_traces_apply(SP_CTX* c, int restore);
int sp_traces_verify(SP_CTX* c);

/* EAC's non-volatile UEFI seed (G4): OfflineUniqueIDRandomSeed under vendor
 * GUID {eaec226f-c9a3-477a-a826-ddc716cdc0e3}.  Same-size rewrite, journaled
 * through NtQuery/SetSystemEnvironmentValueEx and read back. */
int sp_efi_apply(SP_CTX* c, int restore);
int sp_efi_verify(SP_CTX* c);
/* Read-only presence/length probe used by `scan`; no value is logged. */
int sp_efi_seed_present(DWORD* len, DWORD* attr);

/* G5: Boot0000 device-path partition GUID.  The driver detours the Nt EFI
 * query and rewrites the 16-byte GPT signature in the reply; nothing is
 * written to firmware.  apply arms, restore removes the detour, verify
 * re-reads Boot0000 through the hooked path. */
int sp_efi_boot_apply(SP_CTX* c, int restore);
int sp_efi_boot_verify(SP_CTX* c);
void sp_efi_boot_scan(void);
/* Replacement GUID derived from the current id seed (rotates with --new-id). */
int sp_efi_boot_guid(unsigned char out[16]);

/* G7: ACPI OEM ID / OEM table ID rewrite through the physical patch path.
 * The checksum in the table header is recalculated by the host before the
 * driver writes it.  Journaled and reversible. */
int sp_acpi_apply(SP_CTX* c, int restore);
int sp_acpi_verify(SP_CTX* c);
void sp_acpi_scan(void);

/* G6: NVIDIA 16-byte GPU UUID (NVAPI/NVML view).  The value is read through
 * nvidia-smi and the same 16 bytes are replaced in the driver's cached pool
 * copies with the existing RAM sweep.  Volatile; journaled for restore. */
int sp_gpu_uuid_apply(SP_CTX* c, int restore);
int sp_gpu_uuid_verify(SP_CTX* c);
int sp_gpu_uuid_probe(void);
void sp_gpu_uuid_scan(void);
extern unsigned sp_gpu_mode;   /* 1 IRP dispatch, 2 D3DKMTEscape, 3 both */

/* Game-side identity caches (Sentry installation ids, Unity Connect ids in
 * HKCU\Software\Kefir, EOS/DevToDev leftovers).  Reset is one-way: the game
 * regenerates these on the next launch, so there is no journal and no restore.
 * apply returns 0 only when the files were locked (normally: game running). */
int sp_gameids_apply(SP_CTX* c, int restore);
int sp_gameids_verify(SP_CTX* c);
void sp_gameids_audit(void);
int sp_gameids_selftest(void);
/* Proves RegSetValueExA stores REG_SZ as UTF-16LE, which is what the driver
 * decodes for the channel name from its service key. */
int sp_reg_selftest(void);
/* Delete the reset marker (the old ids it carries) after a seed rotation. */
int sp_gameids_marker_clear(void);

/* Unity Windows deviceUniqueIdentifier = SHA1(BaseBoard.SerialNumber +
 * BIOS.SerialNumber + OperatingSystem.SerialNumber), all three read through
 * WMI.  It is the single hardware id the game sends to Sentry and to its
 * backend, so the audit computes it from the live provider view. */
int sp_unity_id_compute(char out[41], char* board, size_t board_cap,
                        char* bios, size_t bios_cap, char* os, size_t os_cap);
/* Record the id before the first apply; a later preflight compares against it */
int sp_unity_baseline_save(void);
int sp_unity_baseline_read(char out[41]);
/* Delete the recorded pre-apply id.  Only valid when no hardware journals are
 * active: the next apply records the current (already fake) id again. */
int sp_unity_baseline_clear(void);
int sp_unity_selftest(void);
/* 1 = live id equals the recorded baseline (the banned id is still live). */
int sp_unity_id_unchanged(void);
void sp_unity_id_audit(void);

int sp_hostname_apply(SP_CTX* c, int restore);
int sp_hostname_verify(SP_CTX* c);
/* 1 when the configured name differs from the active kernel name. */
int sp_hostname_reboot_pending(void);

/* ---- channel client ---------------------------------------------------- */
int  sp_chan_ping(int timeout_ms, SP_REP* out);
int  sp_chan_probe(int timeout_ms, SP_REP* out);
int  sp_chan_settle(int timeout_ms);
int  sp_chan_smbios(const SP_SMBIOS_HDR* hdr, const SP_PATCH* patches,
                    uint32_t count, uint32_t table_len, SP_REP* rep,
                    int timeout_ms);
int  sp_chan_disk(const SP_DISK_HDR* hdr, const SP_RULE* rules,
                  uint32_t count, int enabled, SP_REP* rep, int timeout_ms);
/* Patch the same identity into the storage stack's cached copies (classpnp
 * device descriptor, storport unit extension, NVMe identify data) so park mode
 * keeps returning it after the kernel image is unloaded. */
int  sp_chan_disk_ram(const SP_RULE* rules, uint32_t count, SP_REP* rep,
                      int timeout_ms);
int  sp_chan_tpm(const SP_TPM_HDR* hdr, SP_REP* rep, int timeout_ms);
int  sp_chan_efi(const SP_EFI_HDR* hdr, SP_REP* rep, int timeout_ms);
int  sp_chan_acpi(const SP_ACPI_HDR* hdr, const SP_ACPI_ENT* ents,
                  uint32_t count, int check_only, SP_REP* rep, int timeout_ms);
int  sp_chan_gpu_uuid(const SP_GPU_HDR* hdr, SP_REP* rep, int timeout_ms);
/* OP_HV: sub is SP_HV_PROBE / SP_HV_SELFTEST / SP_HV_START / SP_HV_STOP.
 * Returns 1 when a reply arrived; the outcome is in res->stage and rep->status. */
int  sp_chan_hv(uint32_t sub, SP_SVM_RESULT* res, SP_REP* rep, int timeout_ms);
int  sp_chan_hv_tune(uint32_t credit, SP_SVM_RESULT* res, SP_REP* rep,
                     int timeout_ms);
/* OP_HV / SP_HV_CREDIT: send the per-processor credit corrections the caller
 * measured from ring 3. */
int  sp_chan_hv_credit(const SP_SVM_CREDIT* in, SP_SVM_RESULT* res, SP_REP* rep,
                       int timeout_ms);
int  sp_chan_stat(SP_REP* rep, int timeout_ms);
int  sp_chan_unload(const char* service, SP_REP* rep, int timeout_ms);
int  sp_diag_copy(SP_DIAG* out);
unsigned sp_chan_dump(unsigned char* out, unsigned cap);
unsigned sp_chan_nvstat(unsigned char* out, unsigned cap);
int  sp_chan_stop(void);

/* ---- driver loader ----------------------------------------------------- */
/* park=1 keeps the service key and skips the object-directory hide, so
 * sp_driver_park() can call NtUnloadDriver and remove the image from
 * PsLoadedModuleList before the game starts. */
int  sp_driver_load(const char* exe_dir, int verbose, int park);
int  sp_driver_ready(void);
void sp_driver_unload_hint(void);
/* Unhook, unload the image and delete the service/staged file.  Returns 0 when
 * the module is still resident; the caller must not launch the game then. */
int  sp_driver_park(void);
/* 1 when a module staged from %TEMP% matches a known BYOVD vehicle, i.e. the
 * image a protected game names in "unload ~XXXXXXXX.sys before launching". */
int  sp_resident_vehicle(char* name, DWORD cap);
/* 1 when any kernel module is mapped from a %TEMP%\~*.sys staging path (our
 * image or a leftover vehicle).  Read-only, no handle needed. */
int  sp_resident_self(char* name, DWORD cap);
/* Read-only scan of the service keys for a running known-conflict kernel driver
 * (Sandboxie, Cheat Engine, MSI/RGB ring0 helpers, VM guests, ...) or a kernel
 * service whose image lives in a user-writable staging path.  Returns the number
 * of active findings; installed-but-stopped drivers are logged as information. */
int  sp_driver_conflict_report(void);
/* Channel section suffix negotiated through the service key.  sp_chan_name
 * reads %ProgramData%\RRSpoof\chan.dat and falls back to the build-time name;
 * sp_chan_rotate generates a fresh suffix and persists it; sp_chan_clear
 * removes the persisted name after the image is gone. */
int  sp_chan_name(char* out, size_t cap);
int  sp_chan_rotate(char* out, size_t cap);
void sp_chan_clear(void);
/* Park is a mode, not a one-shot flag: `apply --park` unloads the image, and
 * later processes (the logon `cycle`, preflight, the GUI) must know that the
 * absence of the kernel hooks is expected.  Persisted in
 * %ProgramData%\RRSpoof\park.dat and read by sp_engine_defaults. */
int  sp_park_mode_get(void);
int  sp_park_mode_set(int on);
/* 1 when HiberbootEnabled is set: a shutdown preserves the kernel session, so
 * a staged driver must be cleared with Restart (or by parking it) instead. */
int  sp_fast_startup(void);

/* ---- engine ------------------------------------------------------------ */
int  sp_engine_scan(SP_CTX* c);
int  sp_engine_apply(SP_CTX* c);
int  sp_engine_verify(SP_CTX* c);
int  sp_engine_restore(SP_CTX* c);
int  sp_engine_cycle(SP_CTX* c);
int  sp_engine_preflight(SP_CTX* c);
/* Drop the persistent id seed and the two files that name the previous fake
 * identity.  Refuses while any vector journal is active. */
int  sp_engine_rotate(SP_CTX* c);
/* Read-only report of the identifiers that still come from the hardware. */
void sp_engine_residual_report(SP_CTX* c);
/* Read-only identity inventory for `audit`: registry/OS values plus which
 * journals are currently active. */
void sp_engine_audit_ids(void);
/* Read-only report of registry-vs-hardware mismatches (anti-cheat tamper
 * signals).  Returns the number of mismatches found. */
int  sp_engine_consistency_report(SP_CTX* c);
/* Rebuild every registry view that can be derived from the hardware, so a
 * contaminated machine (spoofed registry, lost journals) can be returned to a
 * consistent state without a backup. */
int  sp_engine_heal(SP_CTX* c);
int  sp_engine_repair(SP_CTX* c);
int  sp_engine_selftest(void);
void sp_engine_defaults(SP_CTX* c);

/* ---- autostart --------------------------------------------------------- */
int  sp_autostart_set(int remove, const char* exe_path);

/* ---- helpers shared by vectors ---------------------------------------- */
int  sp_restart_device(const GUID* classGuid, const char* instanceId, int wait_ms);
int  sp_restart_device_by_key(const GUID* classGuid, const char* matchName,
                              const char* matchValue, int wait_ms);
int  sp_get_device_instance(const GUID* classGuid, const char* matchName,
                            const char* matchValue, char* out, DWORD cap);
int  sp_set_device_string(const GUID* classGuid, const char* instanceId,
                          const GUID* propGuid, DWORD propId,
                          const wchar_t* value);
int  sp_admin_gate(const char* what);
int  sp_refresh_wmi(void);

/* CLI/GUI entry points */
int sp_cli_main(int argc, char** argv);
int sp_gui_run(void);

#endif /* RR_SPOOF_H */
