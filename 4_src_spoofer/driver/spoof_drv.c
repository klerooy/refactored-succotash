/* spoof_drv.c - manually-mapped kernel side of RRSpoof.
 *
 * Two jobs:
 *   - rewrite the serial/model/revision in IOCTL_STORAGE_QUERY_PROPERTY
 *     StorageDeviceProperty replies by hooking the disk driver's
 *     IRP_MJ_DEVICE_CONTROL dispatch and completing through a local routine;
 *   - patch the physical SMBIOS table in place, after locating it through
 *     ntoskrnl's WmipSMBiosTablePhysicalAddress/WmipSMBiosTableLength globals.
 *
 * Transport is the same pagefile-section channel the cheat driver uses: the
 * user side creates a named section, the worker maps it, serves one request per
 * timer tick and writes the reply back.  No thread starts in this image.
 *
 * Build: 3_src_driver/build_spoof.bat (cl /DRIVER, /NODEFAULTLIB).
 */
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef unsigned short     wchar;
typedef long               ntstatus;

#define NT_SUCCESS(s) ((s) >= 0)
#define STATUS_SUCCESS                ((ntstatus)0)
#define STATUS_UNSUCCESSFUL           ((ntstatus)0xC0000001)
#define STATUS_INVALID_PARAMETER      ((ntstatus)0xC000000D)
#define STATUS_ACCESS_DENIED          ((ntstatus)0xC0000022)
#define STATUS_OBJECT_TYPE_MISMATCH   ((ntstatus)0xC0000024)
#define STATUS_INVALID_DEVICE_REQUEST ((ntstatus)0xC0000010)
#define STATUS_DELETE_PENDING         ((ntstatus)0xC0000056)
#define STATUS_NOT_FOUND              ((ntstatus)0xC0000225)
#define STATUS_OBJECT_NAME_NOT_FOUND  ((ntstatus)0xC0000034)
#define STATUS_PROCEDURE_NOT_FOUND    ((ntstatus)0xC000007A)
#define STATUS_INSUFFICIENT_RESOURCES ((ntstatus)0xC000009A)
#define STATUS_BUFFER_TOO_SMALL       ((ntstatus)0xC0000023)
#define STATUS_DEVICE_BUSY            ((ntstatus)0xC00000A1)

#define POOL_NX 0x200u
#define SECTION_VIEW_SIZE 0x40000u
#define IDLE_CLOSE_LOOPS 400u

ntstatus DriverEntry(void* driverObject, void* registryPath);
void* volatile _sp_reloc_anchor = (void*)&DriverEntry;

/* ntoskrnl exports this.  Calling it on our DRIVER_OBJECT makes the object
 * temporary and (via ObpDeleteNameCheck) unlinks the \Driver\<name> entry from
 * the object directory, so an anti-cheat enumerating that directory no longer
 * sees our service name even while the image is resident. */
void ObMakeTemporaryObject(void* object);

u64 __rdtsc(void);
#pragma intrinsic(__rdtsc)
u64 __readcr3(void);
#pragma intrinsic(__readcr3)
u64 __readcr4(void);
#pragma intrinsic(__readcr4)
void _ReadWriteBarrier(void);
#pragma intrinsic(_ReadWriteBarrier)
void __faststorefence(void);
#pragma intrinsic(__faststorefence)

/* No per-load pool tag: the SMBIOS patch list is a static image buffer.  See
 * the note above g_patch_buf. */

#define WIRE_KEY       0x5A5A5A6Bu
#define REQ_ENC        (0x32505253u ^ WIRE_KEY)
#define REP_ENC        (0x32505252u ^ WIRE_KEY)
static u32 req_magic(void) { return REQ_ENC ^ WIRE_KEY; }
static u32 rep_magic(void) { return REP_ENC ^ WIRE_KEY; }

#define OFF_REQ  0x0000u
#define OFF_REP  0x0040u
#define OFF_GEN  0x0080u
#define OFF_DATA 0x1000u
#define OFF_NVSTAT 0x2000u   /* NV control-hook diagnostics inside DATA */

#define OP_PING   0x00u
#define OP_SMBIOS 0x01u
#define OP_DISK   0x02u
#define OP_TPM    0x03u
#define OP_STAT   0x04u
#define OP_UNLOAD 0x05u
#define OP_DISK_RAM 0x06u
#define OP_EFI    0x07u
#define OP_ACPI   0x08u
#define OP_GPUUUID 0x09u
#define OP_HV     0x0Au
#define OP_STOP   0xFEu

/* Reported in REP.reserved on PING.  Defined once in the shared header so the
 * host build and this image cannot disagree; see spoof_proto.h. */
#include "../spoof_proto.h"
#define PROTO     SPOOF_WIRE_PROTO

/* The Windows types above are the driver-local aliases; stop spoof_svm.h from
 * declaring the same names twice. */
#define SP_TYPES 1
#include "spoof_svm.h"

#define ST_PING        0x50u
#define ST_SMBIOS_OK   0x60u
#define ST_SMBIOS_NOP  0x61u
#define ST_SMBIOS_MAP  0x62u
#define ST_SMBIOS_DRIFT 0x63u
#define ST_DISK_OK     0x70u
#define ST_DISK_NODRV  0x71u
#define ST_DISK_NOADM  0x72u
#define ST_DISK_RAM_OK 0x73u
#define ST_DISK_RAM_NONE 0x74u
#define ST_TPM_OK      0x80u
#define ST_TPM_NODRV   0x81u
#define ST_TPM_NOADM   0x82u
#define ST_UNLOAD_OK   0x90u
#define ST_UNLOAD_NODRV 0x91u
#define ST_UNLOAD_FAIL 0x92u
#define ST_UNLOAD_STUCK 0x93u
#define ST_UNLOAD_BUSY 0x94u
#define ST_EFI_OK      0xA0u
#define ST_EFI_NOP     0xA1u   /* Nt implementation or prologue not found  */
#define ST_EFI_NOMAP   0xA2u   /* physical alias for the text page failed  */
#define ST_EFI_DRIFT   0xA3u   /* prologue changed since the scan          */
#define ST_EFI_NOEXP   0xA4u   /* export not resolvable                    */
#define ST_EFI_NOPRO   0xA5u   /* export found, prologue shape unmatched   */
#define ST_EFI_NOPOOL  0xA6u   /* trampoline allocation failed             */
#define ST_EFI_FAR     0xA7u   /* hook out of rel32 range                  */
#define ST_EFI_NOWRITE 0xA8u   /* jump bytes did not stick in the text page */
#define ST_EFI_COVERED 0xA9u   /* SSDT target is the exported query: one hook */
#define ST_ACPI_NOHOOK 0xB3u   /* ACPI API detour could not be installed   */
#define ST_ACPI_NOWRITE 0xB4u  /* jump bytes did not stick in the text page */
#define ST_ACPI_OK     0xB0u
#define ST_ACPI_NOP    0xB1u   /* none of the tables were located          */
#define ST_ACPI_DRIFT  0xB2u   /* header guard changed                     */
#define ST_GPU_OK      0xC0u
#define ST_GPU_NODRV   0xC1u   /* \Driver\nvlddmkm not found               */
#define ST_GPU_NONE    0xC2u   /* UUID not present in the driver image     */
#define ST_GPU_ESC_NOEXP 0xC3u /* dxgkrnl / escape export not resolved     */
#define ST_GPU_ESC_NOPRO 0xC4u /* escape prologue shape unmatched          */
#define ST_GPU_ESC_NOWRITE 0xC5u /* jump bytes did not stick               */
#define ST_GPU_ESC_OK  0xC6u   /* escape hook installed                    */
#define ST_BAD         0x52u

/* Control codes are the ABI values produced by the Windows SDK 10.0.26100.0
 * shared headers (ntddstor.h / ntddscsi.h).  The task brief lists older
 * ctldev computations (0x2D3140 / 0x4D008 / 0x4D024 / 0x4D028); those are not
 * what the installed storage stack accepts, so both spellings are matched.
 * Verified by compiling the macros: PROTOCOL_COMMAND=0x002DD3C0,
 * SCSI_PASS_THROUGH_DIRECT=0x0004D014, ATA_PASS_THROUGH=0x0004D02C,
 * ATA_PASS_THROUGH_DIRECT=0x0004D030. */
#define IOCTL_STORAGE_QUERY_PROPERTY 0x002D1400u
#define IOCTL_STORAGE_PROTOCOL_COMMAND 0x002DD3C0u
#define IOCTL_STORAGE_PROTOCOL_COMMAND_ALT 0x002D3140u
#define IOCTL_SMART_RCV_DRIVE_DATA 0x0007C088u
#define IOCTL_SCSI_PASS_THROUGH 0x0004D004u
#define IOCTL_SCSI_PASS_THROUGH_DIRECT 0x0004D014u
#define IOCTL_SCSI_PASS_THROUGH_DIRECT_ALT 0x0004D008u
#define IOCTL_ATA_PASS_THROUGH 0x0004D02Cu
#define IOCTL_ATA_PASS_THROUGH_ALT 0x0004D024u
#define IOCTL_ATA_PASS_THROUGH_DIRECT 0x0004D030u
#define IOCTL_ATA_PASS_THROUGH_DIRECT_ALT 0x0004D028u
#define IOCTL_TPM_SUBMIT 0x0022C014u
#define IRP_MJ_DEVICE_CONTROL 0x0Eu

/* Request kinds carried in DCTX. */
#define DK_PROP     1u
#define DK_PROTO    2u
#define DK_SCSI     3u
#define DK_SCSI_DIR 4u
#define DK_ATA      5u
#define DK_ATA_DIR  6u
#define DK_SMART    7u
#define DK_SPACE    8u

/* ---- minimal kernel types --------------------------------------------- */
typedef struct { u16 Length, MaximumLength; wchar* Buffer; } USTR;
typedef struct {
    u32 Length, Pad0; void* RootDirectory; USTR* ObjectName;
    u32 Attributes, Pad1; void *SecurityDescriptor, *SecurityQualityOfService;
} OBJ;
typedef struct {
    u32 TitleIndex, Type, DataLength;
    u8  Data[1];
} KVP;
typedef struct { u32 LowPart; long HighPart; } PA;
typedef struct { PA BaseAddress; long long NumberOfBytes; } PM_RANGE;

typedef struct { void* Flink; void* Blink; } LIST_LINKS;
typedef void (*WORKER_ROUTINE)(void*);
typedef struct { LIST_LINKS List; WORKER_ROUTINE WorkerRoutine; void* Parameter; } WORK_ITEM;

/* IRP / IO_STACK_LOCATION offsets for x64 (stable across Win10/Win11).
 * IO_STACK_LOCATION: Parameters at 0x08, CompletionRoutine 0x38, Context 0x40.
 * Parameters.DeviceIoControl: OutputBufferLength +0x00, InputBufferLength
 * +0x08 (ULONG_PTR), IoControlCode +0x10, Type3InputBuffer +0x18. */
#define IRP_SYSBUF   0x18
#define IRP_STATUS   0x30
#define IRP_INFO     0x38
#define IRP_REQMODE  0x40
#define IRP_USERBUF  0x70
#define IRP_CURSTK   0xB8
#define IRP_STACKCNT 0x42
#define IRP_CURLOC   0x43
#define IRP_CANCEL   0x44   /* UCHAR Cancel (header is shifted +0x20 here) */
#define IOS_PARAMS   0x08
#define IOS_CTLCODE  0x10   /* Parameters.DeviceIoControl.IoControlCode */
#define IOS_OUTLEN   0x00   /* Parameters.DeviceIoControl.OutputBufferLength */
#define IOS_INLEN    0x08   /* Parameters.DeviceIoControl.InputBufferLength  */
#define IOS_COMPL    0x38
#define IOS_COMPCTX  0x40
#define IOS_CONTROL  0x03
#define IOS_FILEOBJ  0x30
#define IOS_SIZE     0x48
#define FO_DEVOBJ    0x08
#define FO_FNAME     0x68   /* UNICODE_STRING FileName: len 0x68, buf 0x70     */
#define DEV_DRVOBJ   0x08
#define DEV_REFCNT   0x04
#define DEV_ATTACHED 0x18
#define DEV_VPB      0x38
#define DEV_EXT      0x40
#define DEV_TYPE     0x48   /* DeviceType (Type at 0x00 is IO_TYPE_DEVICE)   */
#define DRV_DEVLIST  0x08
#define DRV_FLAGS    0x10
#define DRV_START    0x18
#define DRV_SIZE     0x20
#define DRV_SECTION  0x28
#define DRV_NAME     0x38
#define DRV_MAJOR    0x70
#define DRV_UNLOAD   0x68
/* DRIVER_OBJECT.Flags bits, from the public wdm.h.  The previous values had
 * these two swapped: 0x1 is DRVO_UNLOAD_INVOKED, not the legacy flag, so the
 * driver told the I/O manager on every tick that an unload was already in
 * progress and NtUnloadDriver returned success without calling the routine. */
#define DRV_LEGACY    0x00000002u /* DRVO_LEGACY_DRIVER */
#define DRV_UNLOADING 0x00000001u /* DRVO_UNLOAD_INVOKED */

#pragma pack(push, 1)
typedef struct {
    u32 magic, seq, op, pid, a0, a1;
    u64 a, b;
} REQ;
typedef struct {
    u32 magic, seq;
    ntstatus status;
    u32 stage;
    u64 hits, blocks, physical;
    u32 length, reserved;
    u32 done;
} REP;

/* Mirrors SP_DIAG in spoof.h and is published at SP_OFF_DIAG (0x88) in the
 * shared view before every reply.  It carries the raw Boot0000 buffer and the
 * ACPI scrub decision, so a mismatch caused by the firmware's own layout is
 * reported instead of silently dropping the vector. */
typedef struct {
    u32 efi_seen, efi_named, efi_rsn, efi_len, efi_off, efi_n;
    u8  efi_buf[0x40];
    u8  efi_name[0x28];
    u32 acpi_used, acpi_tl, acpi_sig, acpi_sum, acpi_flags, acpi_off;
    u32 acpi_st, acpi_len;
    u32 acpi_qst, acpi_qlen, acpi_qret, acpi_qsig;
    u32 nt_rva;
    u8  nt_pro[8];
} DIAG;
static DIAG g_diag;
static u32 g_nt_rva;
static u8 g_nt_pro[8];

typedef struct {
    u32 offset, len;
    u8 old[64];
    u8 newb[64];
} PATCH;
typedef struct {
    u32 count, table_len;
    u64 expect0;
    u32 reserved[4];
} SMB_HDR;
#define VEC_MAX 24
#define VEC_BYTES 64
typedef struct {
    u32 len;
    u32 tag;
    u8  oldb[VEC_BYTES];
    u8  newb[VEC_BYTES];
} VEC;
typedef struct {
    u32 index, flags;
    u32 serial_len, model_len, rev_len;
    u8  old_serial[64], new_serial[64];
    u8  old_model[96], new_model[96];
    u8  old_rev[32], new_rev[32];
    u32 vec_count;
    VEC vec[VEC_MAX];
} RULE;
typedef struct {
    u32 count, enabled;
    u32 reserved[6];
} DISK_HDR;
typedef struct {
    u32 enabled, flags;
    u32 manufacturer;
    u32 vendor1, vendor2, vendor3, vendor4;
    u32 fw1, fw2;
    u32 ek_type, reserved0;
    u8  ek_modulus[256];
    u8  ek_ecc_x[32];
    u8  ek_ecc_y[32];
    u32 reserved[4];
} TPM_HDR;
typedef struct {
    u32 enable;
    u8  guid[16];
    u8  old[16];
    u32 reserved[4];
} EFI_HDR;
typedef struct {
    u8  sig[4];
    u32 len;
    u32 reserved;
    u8  oldhdr[40];
    u8  newhdr[40];
} ACPI_ENT;
typedef struct {
    u32 count;
    u32 flags;
    u32 reserved[6];
} ACPI_HDR;
typedef struct {
    u32 enable;
    u32 txtlen;
    u8  old16[16];
    u8  new16[16];
    char oldtxt[48];
    char newtxt[48];
    u32 reserved[4];
} GPU_HDR;
#pragma pack(pop)

/* The SMBIOS patch list must not be a tagged pool allocation.  EAC's kernel
 * module audits SystemBigPoolInformation against the 46 Windows subsystem tags
 * and flags large allocations whose tag it does not recognise; a random
 * per-load tag is exactly that signature.  A static buffer lives in the image
 * (non-paged .data, since this driver has no PAGE section) and never appears in
 * the BigPool table. */
#define SMB_MAX_PATCH 192
static PATCH g_patch_buf[SMB_MAX_PATCH];

/* ---- imports ----------------------------------------------------------- */
__declspec(dllimport) ntstatus PsLookupProcessByProcessId(void* pid, void** out);
__declspec(dllimport) void*    PsGetCurrentProcessId(void);
__declspec(dllimport) u8       KeGetCurrentIrql(void);
__declspec(dllimport) u8       KfRaiseIrql(u8 irql);
__declspec(dllimport) void     KeLowerIrql(u8 irql);
__declspec(dllimport) u64      KeIpiGenericCall(void* fn, u64 ctx);
void __cpuid(int[4], int);
__declspec(dllimport) void     MmProbeAndLockPages(void* mdl, u32 access, u32 op);
__declspec(dllimport) void*    MmGetSystemAddressForMdlSafe(void* mdl, u32 prio);
__declspec(dllimport) void     MmUnlockPages(void* mdl);
__declspec(dllimport) void*    PsReferencePrimaryToken(void* process);
__declspec(dllimport) void     PsDereferencePrimaryToken(void* token);
__declspec(dllimport) u8       SeTokenIsAdmin(void* token);
__declspec(dllimport) void     ObfDereferenceObject(void* obj);
__declspec(dllimport) void     ObfReferenceObject(void* obj);
__declspec(dllimport) void     ExFreePool(void* p);
__declspec(dllimport) ntstatus IoGetDeviceObjectPointer(USTR* name, u32 access,
                                                        void** file, void** dev);
__declspec(dllimport) void     IoDeleteDevice(void* dev);
__declspec(dllimport) ntstatus IoDeleteSymbolicLink(USTR* link);
/* Undocumented eight-argument form:
 *   (name, attributes, ACCESS_STATE*, desired_access, OBJECT_TYPE*,
 *    KPROCESSOR_MODE, parse_context, PVOID* object)
 * The disassembly of the export confirms byte-wise mode in stack slot 6. */
__declspec(dllimport) ntstatus ObReferenceObjectByName(USTR* name, u32 attrs,
                                                        void* access_state,
                                                        u32 desired_access,
                                                        void* type, u8 mode,
                                                        void* parse, void** out);
__declspec(dllimport) void*    IoDriverObjectType;
__declspec(dllimport) void*    ObGetObjectType(void* obj);
__declspec(dllimport) ntstatus ObReferenceObjectByPointer(void* obj, u32 access,
                                                           void* type, u8 mode);
__declspec(dllimport) ntstatus ZwUnloadDriver(USTR* path);
__declspec(dllimport) void*    MmGetSystemRoutineAddress(USTR* name);
__declspec(dllimport) void*    ExAllocatePoolWithTag(u32 type, u64 size, u32 tag);
__declspec(dllimport) ntstatus NtQuerySystemInformation(u32 cls, void* info,
                                                        u32 len, u32* ret);
__declspec(dllimport) void*    IoGetAttachedDeviceReference(void* dev);
__declspec(dllimport) void*    IoGetDeviceAttachmentBaseRef(void* dev);
__declspec(dllimport) void*    IoGetLowerDeviceObject(void* dev);
__declspec(dllimport) void*    RtlPcToFileHeader(void* pc, void** base);
__declspec(dllimport) u64      RtlCompareMemory(const void* a, const void* b, u64 n);
__declspec(dllimport) u64      KeQueryUnbiasedInterruptTime(void);
__declspec(dllimport) void*    MmMapIoSpace(PA pa, u64 size, u32 protect);
__declspec(dllimport) void     MmUnmapIoSpace(void* base, u64 size);
__declspec(dllimport) u64      MmGetPhysicalAddress(void* va);
__declspec(dllimport) PM_RANGE* MmGetPhysicalMemoryRanges(void);
__declspec(dllimport) u8       MmIsAddressValid(void* va);
/* Writable alias for a read-only page.  Building an MDL over the live buffer
 * and mapping it again yields a fresh writable system-PTE alias of the same
 * physical page, so the store never depends on the original PTE's RW bit and
 * never touches CR0 (whose write faults on this platform). */
__declspec(dllimport) void*    IoAllocateMdl(void* va, u32 len, u8 secondary,
                                             u8 charge_quota, void* irp);
__declspec(dllimport) void     MmBuildMdlForNonPagedPool(void* mdl);
__declspec(dllimport) void*    MmMapLockedPagesSpecifyCache(void* mdl, u32 access,
                                                            u32 cache,
                                                            void* requested,
                                                            u8 bugcheck,
                                                            u32 priority);
__declspec(dllimport) void     MmUnmapLockedPages(void* base, void* mdl);
__declspec(dllimport) void     IoFreeMdl(void* mdl);

/* Safe read of an arbitrary kernel virtual range.  Unlike a plain
 * dereference, MmCopyMemory returns an error instead of bugchecking when the
 * page is absent or the allocation is freed mid-scan (0x50 live-lock we hit
 * in the first pool sweep). */
typedef union { void* VirtualAddress; PA PhysicalAddress; } MM_COPY_ADDRESS;
#define MM_COPY_MEMORY_PHYSICAL 0x1u
#define MM_COPY_MEMORY_VIRTUAL 0x2u
__declspec(dllimport) ntstatus MmCopyMemory(void* target, MM_COPY_ADDRESS src,
                                            u64 len, u32 flags, u64* got);

__declspec(dllimport) ntstatus ZwOpenSection(void** handle, u32 access, OBJ* oa);
__declspec(dllimport) ntstatus ZwMapViewOfSection(void* section, void* process,
                                                  void** base, u64 zeroBits,
                                                  u64 commitSize, void* offset,
                                                  u64* viewSize, u32 inherit,
                                                  u32 allocType, u32 protect);
__declspec(dllimport) ntstatus ZwUnmapViewOfSection(void* process, void* base);
__declspec(dllimport) ntstatus ZwClose(void* handle);
__declspec(dllimport) ntstatus ZwOpenKey(void** handle, u32 access, OBJ* oa);
__declspec(dllimport) ntstatus ZwQueryValueKey(void* handle, USTR* name,
                                               u32 class, void* info, u32 len,
                                               u32* result);
__declspec(dllimport) ntstatus ZwSetValueKey(void* handle, USTR* name, u32 title,
                                             u32 type, void* data, u32 len);

__declspec(dllimport) void ExQueueWorkItem(void* item, u32 queueType);
__declspec(dllimport) void KeInitializeTimer(void* timer);
__declspec(dllimport) void KeInitializeDpc(void* dpc, void* routine, void* context);
__declspec(dllimport) u8   KeSetTimer(void* timer, u64 dueTime, void* dpc);
__declspec(dllimport) u8   KeCancelTimer(void* timer);
__declspec(dllimport) void KeFlushQueuedDpcs(void);
__declspec(dllimport) void KeBugCheckEx(u32 code, u64 p1, u64 p2, u64 p3, u64 p4);
__declspec(dllimport) ntstatus KeDelayExecutionThread(u8 waitMode, u8 alertable,
                                                      long long* interval);

static void*    g_handle;
static void*    g_view;
static u32      g_gen;
static u32      g_last_seq;
static u32      g_idle;
static volatile long g_stop;
static WORK_ITEM g_work;
static __declspec(align(16)) u8 g_timer[0x100];
static __declspec(align(16)) u8 g_dpc[0x100];
static volatile long g_in_work;
static volatile long g_queued;

/* Set in DriverEntry; hide_self() runs from the first worker tick, after the
 * loader has finished the post-DriverEntry bookkeeping. */
static void*    g_driver_obj;
static volatile long g_hidden;
/* Negotiated by the loader through the service key.  Park mode keeps the
 * \Driver name and the service key so user mode can call NtUnloadDriver after
 * the persistent vectors are applied. */
static int      g_park;
static char     g_chan[34];
/* The service key path as DriverEntry received it.  Kept so the unload path can
 * leave its markers in the same key the loader will read them from. */
static wchar    g_svc_path[512];
static USTR     g_svc;
static int      g_mark_tick;

static void zero(void* p, u32 n) { u8* b = (u8*)p; while (n--) *b++ = 0; }
static void copy(void* d, const void* s, u32 n) {
    u8* dd = (u8*)d; const u8* ss = (const u8*)s;
    while (n--) *dd++ = *ss++;
}
static int eq(const void* a, const void* b, u32 n) {
    const u8* x = (const u8*)a; const u8* y = (const u8*)b;
    while (n--) if (*x++ != *y++) return 0;
    return 1;
}
static void sleep_ms(long ms) {
    long long i = -10000LL * (long long)ms;
    KeDelayExecutionThread(0, 0, &i);
}
static u32 wlen(const wchar* s) { u32 n = 0; while (s[n]) ++n; return n; }
static void put_ascii(wchar* d, u32* p, const char* s) {
    while (*s) d[(*p)++] = (wchar)(u8)*s++;
}

/* ---- service-key parameters ------------------------------------------- */
/* DriverEntry receives the registry path of the service that NtLoadDriver just
 * created.  The loader puts Park/Chan there before the image starts, so no
 * global registry key or fixed section name is needed. */
/* Returns the number of bytes copied into out, 0 on failure.  REG_SZ and
 * REG_EXPAND_SZ data are UTF-16LE in the registry even though the loader writes
 * them with RegSetValueExA, so the caller that wants text has to decode it;
 * a raw byte copy would stop at the first zero byte and yield one character. */
static u32 read_service_value(USTR* path, const wchar* name, void* out,
                              u32 cap, u32* type) {
    OBJ oa;
    void* h = 0;
    USTR vn;
    u8 buf[512];
    u32 got = 0, n = 0;
    KVP* kv = (KVP*)buf;
    ntstatus st;
    if (!path || !path->Buffer || !name || !out || !cap) return 0;
    zero(&oa, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = path;
    oa.Attributes = 0x40;               /* OBJ_CASE_INSENSITIVE */
    st = ZwOpenKey(&h, 0x20019u /* KEY_READ */, &oa);
    if (!NT_SUCCESS(st)) return 0;
    vn.Length = (u16)(wlen(name) * 2);
    vn.MaximumLength = vn.Length;
    vn.Buffer = (wchar*)name;
    st = ZwQueryValueKey(h, &vn, 2 /* KeyValuePartialInformation */, buf,
                         sizeof buf, &got);
    if (NT_SUCCESS(st) && got >= 8) {
        n = kv->DataLength;
        if (n > cap) n = cap;
        copy(out, kv->Data, n);
        if (type) *type = kv->Type;
    }
    ZwClose(h);
    return n;
}

static u32 read_service_dword(USTR* path, const wchar* name, u32 fallback) {
    u32 v = fallback, type = 0;
    if (read_service_value(path, name, &v, sizeof v, &type) == sizeof v &&
        type == 4 /* REG_DWORD */)
        return v;
    return fallback;
}

/* Decode a REG_SZ/REG_BINARY channel suffix into a plain ASCII name.  The
 * suffix alphabet is [A-Za-z0-9_], so anything else means the value is not
 * ours and the caller falls back to the build-time name. */
static int read_service_ascii(USTR* path, const wchar* name, char* out,
                              u32 cap) {
    u8 raw[96];
    u32 type = 0, n, i, o = 0;
    if (!out || cap < 2) return 0;
    out[0] = 0;
    n = read_service_value(path, name, raw, sizeof raw, &type);
    if (!n) return 0;
    if (type == 1 /* REG_SZ, UTF-16LE */) {
        for (i = 0; i + 1 < n; i += 2) {
            u32 wc = (u32)raw[i] | ((u32)raw[i + 1] << 8);
            if (!wc) break;
            if (wc > 126 || o + 1 >= cap) return 0;
            out[o++] = (char)wc;
        }
    } else if (type == 3 /* REG_BINARY, raw ANSI */) {
        for (i = 0; i < n && raw[i]; ++i) {
            if (raw[i] > 126 || o + 1 >= cap) return 0;
            out[o++] = (char)raw[i];
        }
    } else {
        return 0;
    }
    out[o] = 0;
    for (i = 0; i < o; ++i) {
        char ch = out[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '_')) {
            out[i] = 0;
            break;
        }
    }
    return out[0] != 0;
}

/* Write one marker back into the service key.  `park` deletes the markers
 * before it calls NtUnloadDriver and reads them afterwards, so the presence of
 * a value is the event it reports on: DriverEntry ran with this key, the first
 * worker tick ran, the unload routine was entered and whether it returned.
 * Without the trail a park that returns STATUS_SUCCESS and leaves the image
 * mapped cannot be told apart from one the I/O manager never acted on. */
static void write_service_value(const wchar* name, u32 type, const void* data,
                                u32 len) {
    OBJ oa;
    void* h = 0;
    USTR vn;
    ntstatus st;
    if (!g_svc.Buffer || !name || !data || !len) return;
    zero(&oa, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &g_svc;
    oa.Attributes = 0x40;               /* OBJ_CASE_INSENSITIVE */
    st = ZwOpenKey(&h, 0x20006u /* KEY_WRITE */, &oa);
    if (!NT_SUCCESS(st)) return;
    vn.Length = (u16)(wlen(name) * 2);
    vn.MaximumLength = vn.Length;
    vn.Buffer = (wchar*)name;
    (void)ZwSetValueKey(h, &vn, 0, type, (void*)data, len);
    ZwClose(h);
}
static void mark_dword(const wchar* name, u32 v) {
    write_service_value(name, 4 /* REG_DWORD */, &v, sizeof v);
}
static void mark_qword(const wchar* name, u64 v) {
    write_service_value(name, 11 /* REG_QWORD */, &v, sizeof v);
}

/* ---- channel ----------------------------------------------------------- */
static void decode_suffix(char* out) {
    /* "SpfChan_9C21" XOR 0xA7 */
    static const u8 e[] = {
        'S' ^ 0xA7, 'p' ^ 0xA7, 'f' ^ 0xA7, 'C' ^ 0xA7,
        'h' ^ 0xA7, 'a' ^ 0xA7, 'n' ^ 0xA7, '_' ^ 0xA7,
        '9' ^ 0xA7, 'C' ^ 0xA7, '2' ^ 0xA7, '1' ^ 0xA7
    };
    u32 i;
    for (i = 0; i < sizeof e; ++i) out[i] = (char)(e[i] ^ 0xA7);
    out[sizeof e] = 0;
}
static void build_name(wchar* dst, u32 session, const char* suffix) {
    u32 p = 0;
    if (!session) put_ascii(dst, &p, "\\BaseNamedObjects\\");
    else {
        char num[4]; int n = 0; u32 s = session;
        put_ascii(dst, &p, "\\Sessions\\");
        do { num[n++] = (char)('0' + (s % 10)); s /= 10; } while (s);
        while (n) dst[p++] = (wchar)num[--n];
        put_ascii(dst, &p, "\\BaseNamedObjects\\");
    }
    put_ascii(dst, &p, suffix);
    dst[p] = 0;
}
static int open_section(const wchar* name) {
    USTR us;
    OBJ oa;
    ntstatus st;
    u64 vs = SECTION_VIEW_SIZE;
    us.Length = (u16)(wlen(name) * 2);
    us.MaximumLength = us.Length;
    us.Buffer = (wchar*)name;
    zero(&oa, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40;
    st = ZwOpenSection(&g_handle, 0x7, &oa);
    if (!NT_SUCCESS(st)) { g_handle = 0; return 0; }
    st = ZwMapViewOfSection(g_handle, (void*)-1, &g_view, 0, 0, 0, &vs, 2, 0, 0x04);
    if (!NT_SUCCESS(st)) {
        ZwClose(g_handle);
        g_handle = 0; g_view = 0;
        return 0;
    }
    return 1;
}
static int channel_open(void) {
    wchar name[96]; char suffix[34]; u32 s;
    if (g_chan[0]) {
        u32 i;
        for (i = 0; i < sizeof g_chan && g_chan[i]; ++i) suffix[i] = g_chan[i];
        suffix[i] = 0;
    } else {
        decode_suffix(suffix);
    }
    for (s = 0; s < 16; ++s) {
        build_name(name, s, suffix);
        if (open_section(name)) return 1;
    }
    return 0;
}
static void channel_close(void) {
    if (g_view) { ZwUnmapViewOfSection((void*)-1, g_view); g_view = 0; }
    if (g_handle) { ZwClose(g_handle); g_handle = 0; }
}
static void* ch(u32 off) { return g_view ? (u8*)g_view + off : 0; }

static int caller_admin(u32 pid) {
    void* proc = 0;
    void* tok;
    int ok = 0;
    if (!pid) return 0;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((void*)(u64)pid, &proc))) return 0;
    tok = PsReferencePrimaryToken(proc);
    if (tok) {
        ok = SeTokenIsAdmin(tok) != 0;
        PsDereferencePrimaryToken(tok);
    }
    ObfDereferenceObject(proc);
    return ok;
}

/* ---- SMBIOS ------------------------------------------------------------ */
static void* ntos_base(void) {
    void* base = 0;
    if (RtlPcToFileHeader((void*)&MmMapIoSpace, &base) && base) return base;
    return 0;
}
static u32 pe_size(void* base) {
    u8* b = (u8*)base;
    u32 lf = *(u32*)(b + 0x3C);
    if (lf < 0x40 || lf > 0x1000) return 0;
    if (*(u32*)(b + lf) != 0x00004550u) return 0;
    return *(u32*)(b + lf + 0x18 + 0x38);
}
static u8* find_pat(u8* base, u32 size, const u8* pat, const u8* msk, u32 n) {
    u32 i, j;
    if (!base || size < n) return 0;
    for (i = 0; i + n <= size; ++i) {
        for (j = 0; j < n; ++j)
            if (msk[j] && base[i + j] != pat[j]) break;
        if (j == n) return base + i;
    }
    return 0;
}
typedef struct { u64 ptr; u32 len; } SMB_CAND;

/* The init path allocates a pool buffer and stores the *virtual* address in
 * the first global, so candidates are validated before any dereference.  Two
 * call sites match the load pair; only one owns the real globals, and a wrong
 * pick would read unrelated kernel data, so every candidate is checked. */
static int in_image(void* base, u32 size, u64 p) {
    u64 b = (u64)base;
    return p >= b && p + 4 <= b + size;
}
static u32 find_smbios(SMB_CAND* out, u32 max) {
    static const u8 p1[] = { 0x48,0x8B,0x0D,0,0,0,0,0x48,0x85,0xC9,0x74,0,0x8B,0x15 };
    static const u8 m1[] = { 1,1,1,0,0,0,0,1,1,1,1,0,1,1 };
    void* base = ntos_base();
    u32 size, off = 0, n = 0;
    if (!base || !max) return 0;
    size = pe_size(base);
    if (!size || size > 0x4000000u) return 0;
    while (off + sizeof p1 <= size && n < max) {
        u8* p = find_pat((u8*)base + off, size - off, p1, m1, sizeof p1);
        u64 t1, t2, v;
        u32 l, k, dup = 0;
        if (!p) break;
        off = (u32)(p - (u8*)base) + 1;
        t1 = (u64)(p + 7 + (long)(int)*(u32*)(p + 3));
        /* Same instruction triple loads the length global; deriving it here
         * removes the dependency on a separate call-site pattern that moved
         * between kernel builds. */
        t2 = (u64)(p + 18 + (long)(int)*(u32*)(p + 14));
        if (!in_image(base, size, t1) || !in_image(base, size, t2)) continue;
        v = *(u64*)t1;
        l = *(u32*)t2;
        if (!v || l < 16 || l > 0x200000u) continue;
        for (k = 0; k < n; ++k) if (out[k].ptr == v) dup = 1;
        if (!dup) { out[n].ptr = v; out[n].len = l; ++n; }
    }
    return n;
}
static int kv_span_ok(u64 a, u32 n) {
    return n && MmIsAddressValid((void*)a) &&
           MmIsAddressValid((void*)(a + n - 1));
}
/* The cached copy starts with a small header before the table; the exact
 * prefix size differs between builds, so probe the usual offsets and accept
 * the first one whose first eight bytes are the scanned table. */
static u8* resolve_cached(u64 p, u64 expect0, u32 tlen) {
    u32 k;
    for (k = 0; k <= 16; k += 4) {
        u64 a = p + k;
        if (!kv_span_ok(a, tlen)) continue;
        if (*(u64*)a == expect0) return (u8*)a;
    }
    return 0;
}
static u8* map_phys_span(u64 pa, u32 tlen, void** base, u64* blen) {
    u64 page = pa & ~0xFFFull;
    u32 off = (u32)(pa & 0xFFFull);
    u64 sz = (u64)off + tlen;
    void* m;
    if (sz < 8 || sz > 0x400000u) return 0;
    m = MmMapIoSpace(*(PA*)&page, sz, 0);
    if (!m) return 0;
    *base = m; *blen = sz;
    return (u8*)m + off;
}
static int phys_in_ram(u64 pa) {
    PM_RANGE* r = MmGetPhysicalMemoryRanges();
    PM_RANGE* it;
    int ok = 0;
    if (!r) return 0;
    for (it = r; it->NumberOfBytes; ++it) {
        u64 b = ((u64)it->BaseAddress.HighPart << 32) | it->BaseAddress.LowPart;
        u64 n = (u64)it->NumberOfBytes;
        if (pa >= b && pa + 8 <= b + n) { ok = 1; break; }
    }
    ExFreePool(r);
    return ok;
}

/* One MDL alias of the target page with the same cache type as the image
 * mapping, so the store is coherent with instruction fetch.  The alias must
 * describe the same bytes before it is trusted with a store; a wrong frame
 * (a pageable page that went out between the residency check and the MDL)
 * simply fails the compare and nothing is written. */
static int text_write_mdl(u64 target, const u8* bytes, u32 n, int probe) {
    void* mdl;
    u8* map;
    u8 irql;
    int ok = 0;
    mdl = IoAllocateMdl((void*)target, n, 0, 0, 0);
    if (!mdl) return 0;
    if (probe) MmProbeAndLockPages(mdl, 0 /* KernelMode */, 1 /* IoWrite */);
    else       MmBuildMdlForNonPagedPool(mdl);
    map = (u8*)MmMapLockedPagesSpecifyCache(mdl, 0 /* KernelMode */,
                                            1 /* MmCached */, 0, 0, 0x10);
    if (map) {
        if (RtlCompareMemory(map, (void*)target, n) == n) {
            irql = KfRaiseIrql(2);
            copy(map, bytes, n);
            __faststorefence();
            KeLowerIrql(irql);
            ok = 1;
        }
        MmUnmapLockedPages(map, mdl);
    }
    if (probe) MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    return ok && RtlCompareMemory((void*)target, bytes, n) == n;
}

/* Cross-modifying-code completion.  A store into a page that a core has
 * already decoded does not become visible to that core's instruction stream
 * until it executes a serializing instruction; on AMD the op cache in
 * particular can keep replaying the old uops.  KeIpiGenericCall runs the
 * callback on every processor, and CPUID is the architecturally defined
 * serialization point, so after this every core fetches the patched bytes.
 * This is the step that makes an inline hook actually take effect here. */
static u64 text_flush_cb(u64 ctx) {
    int r[4];
    (void)ctx;
    __cpuid(r, 0);
    return 0;
}
static void text_flush(void) {
    __faststorefence();
    if (KeGetCurrentIrql() <= 1)
        (void)KeIpiGenericCall((void*)text_flush_cb, 0);
}

/* Write bytes into a read-only kernel text page.  The old path stored through
 * an MmMapIoSpace alias of the physical frame; that alias is uncached while the
 * image page is cached, and on this platform a store through a differently
 * typed alias of the same page never reaches the executing mapping - the jump
 * was installed and silently ignored.  The page is mapped again through an MDL
 * with MmCached, so the store lands in the exact cache line the CPU fetches
 * from (the mechanism ram_force_write uses, proven on the pool patches).  Both
 * the nonpaged-pool builder and a real lock are tried, then the physical alias
 * as a last resort; every path reads the live VA back, and a broadcast
 * serializing IPI then makes the new bytes visible to every instruction
 * stream. */
static int text_write(u64 target, const u8* bytes, u32 n) {
    int ok = 0;
    if (!target || !bytes || !n || n > 16) return 0;
    if (RtlCompareMemory((void*)target, bytes, n) == n) return 1;
    if (!MmIsAddressValid((void*)target) ||
        !MmIsAddressValid((void*)(target + n - 1))) return 0;
    if (text_write_mdl(target, bytes, n, 0)) ok = 1;
    else if (text_write_mdl(target, bytes, n, 1)) ok = 1;
    else {
        u64 pa = MmGetPhysicalAddress((void*)target);
        void* mb = 0;
        u64 ml = 0;
        u8* m = map_phys_span(pa, n, &mb, &ml);
        if (m) {
            if (RtlCompareMemory(m, (void*)target, n) == n) {
                u8 irql = KfRaiseIrql(2);
                copy(m, bytes, n);
                __faststorefence();
                KeLowerIrql(irql);
            }
            MmUnmapIoSpace(mb, ml);
        }
        ok = (RtlCompareMemory((void*)target, bytes, n) == n);
    }
    if (ok) text_flush();
    return ok;
}
/* Fallback: scan ntoskrnl writable data for a PHYSICAL_ADDRESS whose mapped
 * first bytes equal the table header the user sent.  WmipSMBiosTableLength sits
 * near the address in the data section, so a nearby matching dword is used as
 * a cheap filter before any mapping.  The table may be unaligned and may live
 * in reserved firmware memory, so alignment and the RAM map are not required;
 * a length hint plus a low-address cap keeps the probes narrow. */
static int scan_phys_ptr(u64 expect0, u32 want_len, u64* out) {
    void* base = ntos_base();
    u32 size;
    u8* b = (u8*)base;
    u32 lf, opt, nsec, si;
    u8* sec;
    if (!base) return 0;
    size = pe_size(base);
    if (!size) return 0;
    lf = *(u32*)(b + 0x3C);
    opt = *(u16*)(b + lf + 0x14);
    nsec = *(u16*)(b + lf + 0x06);
    sec = b + lf + 0x18 + opt;
    for (si = 0; si < nsec && si < 16; ++si, sec += 0x28) {
        u32 va = *(u32*)(sec + 0x0C);
        u32 vs = *(u32*)(sec + 0x08);
        u32 ch = *(u32*)(sec + 0x24);
        u32 off;
        if (!(ch & 0x80000000u)) continue;         /* writable only */
        if (!vs || va + vs > size) continue;
        for (off = 0; off + 24 < vs; off += 8) {
            u64 v = *(u64*)(b + va + off);
            void* mbase = 0;
            u64 mlen = 0;
            u8* t;
            if (!v || v > 0x100000000ull) continue;   /* below 4 GB      */
            if (*(u32*)(b + va + off + 8) != want_len &&
                *(u32*)(b + va + off + 12) != want_len &&
                *(u32*)(b + va + off + 16) != want_len &&
                *(u32*)(b + va + off + 24) != want_len) continue;
            if (!phys_in_ram(v) && v >= 0x1000000ull) continue;
            t = map_phys_span(v, 8, &mbase, &mlen);
            if (t) {
                int hit = (*(u64*)t == expect0);
                MmUnmapIoSpace(mbase, mlen);
                if (hit) { *out = v; return 1; }
            }
        }
    }
    return 0;
}
#define SMB_MAX_CAND 6
static int smb_sum_ok(const u8* p, u32 n) {
    u32 i, s = 0;
    for (i = 0; i < n; ++i) s += p[i];
    return (s & 0xFFu) == 0;
}
/* The firmware table is announced by an entry point in the BIOS area or the
 * EBDA.  Reading it through the entry point reaches the same bytes a kernel
 * anti-cheat maps directly, independently of the WMI cache. */
static u8* scan_entry(u64 start, u32 span, u32 want_len, u64* pa) {
    void* base = 0;
    u64 bs = 0;
    u8* m;
    u32 off;
    u8* hit = 0;
    m = map_phys_span(start, span, &base, &bs);
    if (!m) return 0;
    for (off = 0; off + 0x20 <= span; off += 16) {
        u8* e = m + off;
        if (e[0] == '_' && e[1] == 'S' && e[2] == 'M' && e[3] == '3' &&
            e[4] == '_' && e[6] >= 0x18 && e[6] <= 0x40 &&
            smb_sum_ok(e, e[6])) {
            u32 l = *(u32*)(e + 0x0C);
            u64 a = *(u64*)(e + 0x10);
            if (l == want_len && a && a < 0x100000000000ull) {
                *pa = a; hit = e; break;
            }
        }
    }
    if (!hit) {
        for (off = 0; off + 0x20 <= span; off += 16) {
            u8* e = m + off;
            if (e[0] == '_' && e[1] == 'S' && e[2] == 'M' && e[3] == '_' &&
                e[5] >= 0x1E && e[5] <= 0x40 && smb_sum_ok(e, e[5]) &&
                e[0x10] == '_' && e[0x11] == 'D' && e[0x12] == 'M' &&
                e[0x13] == 'I' && e[0x14] == '_' &&
                smb_sum_ok(e + 0x10, 0x0F)) {
                u32 l = *(u32*)(e + 0x16);
                u32 a = *(u32*)(e + 0x1A);
                if (l == want_len && a) { *pa = a; hit = e; break; }
            }
        }
    }
    MmUnmapIoSpace(base, bs);
    return hit;
}
static int find_fw_table(u32 want_len, u64* pa) {
    if (scan_entry(0xF0000, 0x10000, want_len, pa)) return 1;
    if (scan_entry(0xE0000, 0x10000, want_len, pa)) return 1;
    if (scan_entry(0x9F000, 0x1000, want_len, pa)) return 1;
    return 0;
}
static u32 patch_table(u8* tab, u32 len, const PATCH* p, u32 n, u32* blocks) {
    u32 i, hits = 0;
    for (i = 0; i < n; ++i) {
        const PATCH* q = &p[i];
        if (!q->len || q->len > 64 || q->offset + q->len > len) { ++*blocks; continue; }
        /* Already at the requested value: satisfied, not drift.  This makes
         * apply/restore idempotent and lets a restore on a freshly booted
         * machine (table back to the firmware's own bytes) finish cleanly. */
        if (eq(tab + q->offset, q->newb, q->len)) { ++hits; continue; }
        if (!eq(tab + q->offset, q->old, q->len)) { ++*blocks; continue; }
        copy(tab + q->offset, q->newb, q->len);
        ++hits;
    }
    return hits;
}
static ntstatus do_smbios(const SMB_HDR* h, const PATCH* p, REP* r) {
    SMB_CAND cand[SMB_MAX_CAND];
    u32 nc, ci, len, hits = 0, blocks = 0, hh;
    u8* tab = 0;
    void* unmap = 0;
    u64 unmap_len = 0, phys = 0, fw_phys = 0;
    if (!h->count || h->count > 192) return STATUS_INVALID_PARAMETER;
    if (!h->expect0 || h->table_len < 16 || h->table_len > 0x200000u)
        return STATUS_INVALID_PARAMETER;
    len = h->table_len;

    /* Firmware copy first: every reader that maps the table (including a
     * kernel anti-cheat) sees the edit even before WMI is queried again. */
    if (find_fw_table(len, &fw_phys)) {
        u8* t = map_phys_span(fw_phys, len, &unmap, &unmap_len);
        if (t && *(u64*)t == h->expect0) {
            hits += patch_table(t, len, p, h->count, &blocks);
            phys = fw_phys;
        }
        if (unmap) { MmUnmapIoSpace(unmap, unmap_len); unmap = 0; }
    }

    /* Kernel cache: the RSMB query handler copies this to user mode, so the
     * physical edit alone would leave GetSystemFirmwareTable/WMI unchanged. */
    nc = find_smbios(cand, SMB_MAX_CAND);
    for (ci = 0; ci < nc && !tab; ++ci) {
        if (cand[ci].ptr >= 0xFFFF800000000000ull) {
            /* Current kernels keep the firmware snapshot in nonpaged pool and
             * store its virtual address; the table follows a small header. */
            tab = resolve_cached(cand[ci].ptr, h->expect0, len);
        } else {
            u8* t = map_phys_span(cand[ci].ptr, len, &unmap, &unmap_len);
            if (t && *(u64*)t == h->expect0) tab = t;
            else if (unmap) { MmUnmapIoSpace(unmap, unmap_len); unmap = 0; }
        }
        if (tab) phys = cand[ci].ptr;
    }
    if (!tab && scan_phys_ptr(h->expect0, len, &phys)) {
        u8* t = map_phys_span(phys, len, &unmap, &unmap_len);
        if (t && *(u64*)t == h->expect0) tab = t;
        else if (unmap) { MmUnmapIoSpace(unmap, unmap_len); unmap = 0; }
    }
    if (tab) hh = patch_table(tab, len, p, h->count, &blocks);
    else hh = 0;
    hits += hh;
    if (unmap) MmUnmapIoSpace(unmap, unmap_len);

    if (!hits && !blocks) { r->stage = ST_SMBIOS_NOP; return STATUS_NOT_FOUND; }
    if (!hits) { r->stage = ST_SMBIOS_DRIFT; return STATUS_UNSUCCESSFUL; }
    r->stage = ST_SMBIOS_OK;
    r->physical = phys ? phys : fw_phys;
    r->length = len;
    r->hits = hits;
    r->blocks = 0;                 /* already-patched aliases are not drift */
    return STATUS_SUCCESS;
}

/* ---- G5: Boot0000 device-path partition GUID --------------------------- */
/* EAC parses Boot0000 from the UEFI variable store.  The HD() device-path
 * node carries the 16-byte GPT partition GUID of the system partition at
 * node+0x18.  The node is located by its own signature (type 4, subtype 1,
 * length 0x2A), because the UTF-16 description that precedes it changes with
 * the boot entry's label and the classic 0x48 offset only holds for the
 * default 20-character description.  The query detour is installed on the
 * function the platform actually uses; the hook only rewrites the reply
 * buffer, the firmware value is never touched and the whole edit disappears
 * when the detour is removed. */
/* Accepted prologues.  Each entry is a whole number of instructions with the
 * length stored, so the trampoline can copy exactly these bytes and resume at
 * target+len.  All of them are position independent (no RIP-relative operand,
 * no branch), which is what makes the copy safe to run from pool.  When none
 * matches the machine's ntoskrnl the hook reports ST_EFI_NOP instead of
 * writing a partial instruction. */
typedef struct { u8 b[8]; u32 len; } PROLOGUE;
static const PROLOGUE g_prologues[] = {
    { { 0x48,0x89,0x5C,0x24,0x08 },              5 }, /* mov [rsp+8],rbx   */
    { { 0x48,0x89,0x4C,0x24,0x08 },              5 }, /* mov [rsp+8],rcx   */
    { { 0x48,0x89,0x54,0x24,0x08 },              5 }, /* mov [rsp+8],rdx   */
    { { 0x4C,0x89,0x44,0x24,0x08 },              5 }, /* mov [rsp+8],r8    */
    { { 0x4C,0x89,0x4C,0x24,0x08 },              5 }, /* mov [rsp+8],r9    */
    { { 0x48,0x8B,0xC4,0x48,0x89,0x58,0x08 },    7 }, /* rax=rsp;[rax+8]=rbx  */
    { { 0x48,0x8B,0xC4,0x48,0x89,0x48,0x08 },    7 }, /* rax=rsp;[rax+8]=rcx  */
    { { 0x48,0x8B,0xC4,0x48,0x89,0x50,0x08 },    7 }, /* rax=rsp;[rax+8]=rdx  */
    { { 0x48,0x8B,0xC4,0x48,0x89,0x68,0x10 },    7 }, /* rax=rsp;[rax+0x10]=rbp */
    { { 0x48,0x8B,0xC4,0x48,0x89,0x70,0x10 },    7 }, /* rax=rsp;[rax+0x10]=rsi */
    { { 0x48,0x8B,0xC4,0x48,0x89,0x70,0x20 },    7 }, /* rax=rsp;[rax+0x20]=rsi */
    { { 0x48,0x8B,0xC4,0x48,0x89,0x78,0x18 },    7 }, /* rax=rsp;[rax+0x18]=rdi */
    { { 0x48,0x8B,0xC4,0x48,0x89,0x78,0x20 },    7 }, /* rax=rsp;[rax+0x20]=rdi */
    { { 0x48,0x89,0x5C,0x24,0x10 },              5 }, /* mov [rsp+0x10],rbx  */
                                                        /* (dxgkrnl!NtGdiDdD-  */
                                                        /*  DIEscape)          */
    { { 0x40,0x53,0x56,0x57,0x41,0x54,0x41,0x55 }, 8 }, /* push rbx,rsi,rdi,   */
                                                        /* r12,r13 (NtQuery...  */
                                                        /* EnvironmentValueEx)  */
    { { 0x40,0x53,0x48,0x83,0xEC,0x30 },            6 }  /* push rbx;sub rsp,30h */
                                                        /* (NtQuerySystem-      */
                                                        /*  Information)        */
};
/* Resolved image provenance for a module other than ntoskrnl.  A hook that
 * lives outside ntoskrnl records the exact image base, size and export RVA it
 * was installed on, so a diagnostic proves which file/entry was patched. */
typedef struct { u64 base; u32 size; u32 order; } MOD_INFO;
static int module_info_by_name(const char* leaf, MOD_INFO* out);
static u64 image_export(void* base, u32 size, const char* want);
static void* drv_lookup(const wchar* name);

/* ---- stale detour recovery --------------------------------------------- */
/* A run that ends before restore (a host crash, a killed process, a forced
 * reboot of the loader path) leaves the E9 jump it installed in ntoskrnl text
 * pointing at a pool trampoline owned by the previous driver instance.  That
 * jump is system-wide: every caller of the patched function keeps executing
 * the old trampoline, and once the pool is reused the kernel calls whatever
 * landed there.  This boot found exactly that state on the firmware-variable
 * query, which also made the class-0x4C system-information probe fail.
 *
 * Only a jump that is provably ours is reverted: the destination must still
 * carry one of the exact prologues from g_prologues, followed by the
 * "jmp qword ptr [rip+0]" tail whose absolute target is the byte after that
 * prologue in the patched function.  That shape only exists in a trampoline
 * this driver family built, so an unrelated jump is never touched. */
static u32 g_stale_fixed;

static int stale_restore_at(u64 at, u8* base, u32 size) {
    u64 t;
    u32 pi, ncand = (u32)(sizeof g_prologues / sizeof g_prologues[0]);
    long long d;
    if (*(u8*)at != 0xE9) return 0;
    d = (long long)*(int*)(at + 1);
    t = at + 5 + d;
    if (in_image(base, size, t)) return 0;     /* ordinary in-image branch  */
    if (t < 0xFFFF800000000000ull) return 0;   /* not a kernel pool address */
    if (!MmIsAddressValid((void*)t)) return 0;
    for (pi = 0; pi < ncand; ++pi) {
        u32 len = g_prologues[pi].len;
        u8* tail;
        if (!MmIsAddressValid((void*)(t + len + 13))) continue;
        if (!eq((void*)t, g_prologues[pi].b, len)) continue;
        tail = (u8*)(t + len);
        if (tail[0] != 0xFF || tail[1] != 0x25 ||
            tail[2] || tail[3] || tail[4] || tail[5]) continue;
        if (*(u64*)(tail + 6) != at + len) continue;
        if (!text_write(at, g_prologues[pi].b, len)) return 0;
        return 1;
    }
    return 0;
}

static u32 stale_unhook_image(u8* base, u32 size) {
    u32 pe, nsec, optsz, i, k, fixed = 0;
    u8* sh;
    if (!base || size < 0x200) return 0;
    pe = *(u32*)(base + 0x3C);
    if (pe < 0x40 || pe > 0x1000 || *(u32*)(base + pe) != 0x00004550u) return 0;
    nsec = *(u16*)(base + pe + 6);
    optsz = *(u16*)(base + pe + 20);
    sh = base + pe + 24 + optsz;
    for (i = 0; i < nsec && i < 96; ++i) {
        u8* s = sh + (u64)i * 40;
        u32 vs = *(u32*)(s + 8);
        u32 va = *(u32*)(s + 12);
        u32 rs = *(u32*)(s + 16);
        u32 ch = *(u32*)(s + 36);
        u32 lim;
        if (!(ch & 0x20000000u)) continue;       /* not executable        */
        if (ch & 0x02000000u) continue;          /* discarded after boot  */
        if (!rs || va >= size) continue;
        lim = (vs && vs < rs) ? vs : rs;
        if (va + lim > size) lim = size - va;
        for (k = 0; k + 5 <= lim; ++k) {
            u64 at = (u64)(base + va + k);
            if (*(u8*)at != 0xE9) continue;
            if (stale_restore_at(at, base, size)) ++fixed;
        }
    }
    return fixed;
}

/* Recover jumps left by a previous instance in every image this driver has
 * ever detoured.  ntoskrnl carries the firmware-variable hooks; dxgkrnl
 * carries the D3DKMTEscape hook.  A reboot clears both, but a re-load inside
 * one boot must not execute a pool trampoline that no longer exists. */
static u32 stale_unhook_all(void) {
    u32 fixed = 0;
    u8* base = (u8*)ntos_base();
    MOD_INFO dx;
    if (base) fixed += stale_unhook_image(base, pe_size(base));
    if (module_info_by_name("dxgkrnl.sys", &dx))
        fixed += stale_unhook_image((u8*)dx.base, dx.size);
    return fixed;
}

static const u8 g_efi_global_guid[16] = {
    0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11,
    0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C
};

typedef ntstatus (*EFI_QUERY_FN)(USTR* name, void* guid, void* value,
                                 u32* len, u32* attr);

/* One detour.  The rewrite itself only needs the first three parameters
 * (name, vendor GUID, value buffer), which every firmware-variable reader
 * shares; the fourth is a length pointer on the Ex export and a plain length
 * value on the internal system-call worker, so it is never interpreted.  That
 * keeps the hook correct for both ABIs. */
typedef struct {
    u64 target;
    u8  orig[8];
    u8  patched[8];
    u32 len;
    u8* tramp;
    u32 installed;
    u32 stage;
    volatile u32 patches;
    volatile u32 calls;
} EFI_HOOK;

#define EFI_HOOKS   2
#define EFI_HOOK_EX 0
#define EFI_HOOK_NT 1

static EFI_HOOK g_efi[EFI_HOOKS];
static u8 g_efi_guid[16];
static u8 g_efi_old[16];
static u32 g_efi_old_set;
static u32 g_efi_armed;

/* What the last efi_rewrite call actually received and decided.  The shared
 * diagnostic block is published for the whole request and proved ambiguous,
 * so these values travel inside the reply itself (coherent with the status). */
typedef struct {
    u32 armed, named, guid_ok, old_set;
    u32 name_len, n, hits, off;
} EFI_LAST;
static EFI_LAST g_efi_last;

static int nt_efi_ssn(u32* out) {
    wchar nm[] = { 'Z','w','Q','u','e','r','y','S','y','s','t','e','m',
                   'E','n','v','i','r','o','n','m','e','n','t','V','a','l',
                   'u','e','E','x', 0 };
    USTR us;
    u8* zw;
    u32 i, ssn = 0;
    us.Length = (u16)(wlen(nm) * 2);
    us.MaximumLength = us.Length;
    us.Buffer = nm;
    zw = (u8*)MmGetSystemRoutineAddress(&us);
    if (!zw) return 0;
    /* Current builds use "mov rax, rsp; cli; ...; mov eax, <ssn>; jmp", older
     * ones "mov r10, rcx; mov eax, <ssn>".  Locate the mov eax,imm32 that is
     * immediately followed by the jump, which both shapes share. */
    for (i = 3; i + 6 < 40; ++i) {
        if (zw[i] == 0xB8 && zw[i + 5] == 0xE9) {
            ssn = *(u32*)(zw + i + 1);
            break;
        }
    }
    if (ssn >= 0x1000) return 0;
    *out = ssn;
    return 1;
}

static u64 ntos_export(const wchar* nm) {
    USTR us;
    u32 n = wlen(nm);
    us.Length = (u16)(n * 2);
    us.MaximumLength = us.Length;
    us.Buffer = (wchar*)nm;
    return (u64)MmGetSystemRoutineAddress(&us);
}

/* ---- loaded images ----------------------------------------------------- */
/* Second source for an image base/size: the DRIVER_OBJECT header keeps
 * DriverStart/DriverSize at fixed offsets and is not filtered by the class-11
 * query policy.  Current kernels return real bases to kernel-mode callers, but
 * a build that applies the user-mode redaction to every caller would otherwise
 * make the escape hook silently report "export not resolved".  The leaf name
 * ("dxgkrnl.sys") becomes \Driver\dxgkrnl; a missing service is not an error,
 * it just means this fallback has nothing to offer. */
static int driver_info_by_name(const char* leaf, MOD_INFO* out) {
    wchar nm[64];
    u32 p = 0, i = 0;
    void* obj;
    put_ascii(nm, &p, "\\Driver\\");
    while (leaf[i] && leaf[i] != '.' && p + 1 < sizeof nm / sizeof nm[0])
        nm[p++] = (wchar)leaf[i++];
    nm[p] = 0;
    obj = drv_lookup(nm);
    if (!obj) return 0;
    out->base = *(u64*)((u8*)obj + DRV_START);
    out->size = *(u32*)((u8*)obj + DRV_SIZE);
    out->order = 0;
    ObfDereferenceObject(obj);
    return out->base && out->size;
}

/* Class 11 (SystemModuleInformation) is the only runtime source that names
 * every loaded image together with its real base and size.  The exact values
 * are recorded in the hook diagnostics; no image RVA is compiled in. */
static int module_info_by_name(const char* leaf, MOD_INFO* out) {
    typedef ntstatus (*QSI11)(u32, void*, u32, u32*);
    QSI11 qsi = (QSI11)ntos_export(L"ZwQuerySystemInformation");
    u32 cap = 0x40000, i, n, tries;
    ntstatus st = STATUS_UNSUCCESSFUL;
    u8* buf = 0;
    if (!qsi || !leaf || !out) return 0;
    for (tries = 0; tries < 4; ++tries) {
        u32 ret = 0;
        buf = (u8*)ExAllocatePoolWithTag(0, cap, 0x4D4F4450u);
        if (!buf) return 0;
        st = qsi(11, buf, cap, &ret);
        if (NT_SUCCESS(st) && ret <= cap) break;
        ExFreePool(buf);
        buf = 0;
        if (st != (ntstatus)0xC0000004u) return 0;
        cap *= 2;
        if (cap > 0x400000u) return 0;
    }
    if (!buf) return 0;
    n = *(u32*)buf;
    {
        u8* e = buf + 8;
        for (i = 0; i < n && i < 1024; ++i, e += 0x128) {
            u8* path = e + 0x28;
            u32 pl = 0, ll = 0, k;
            while (pl < 256 && path[pl]) ++pl;
            while (leaf[ll]) ++ll;
            if (!ll || pl < ll) continue;
            for (k = 0; k < ll; ++k) {
                u8 a = path[pl - ll + k];
                u8 b = (u8)leaf[k];
                if (a >= 'A' && a <= 'Z') a = (u8)(a + 32);
                if (b >= 'A' && b <= 'Z') b = (u8)(b + 32);
                if (a != b) break;
            }
            if (k != ll) continue;
            out->base = *(u64*)(e + 0x10);
            out->size = *(u32*)(e + 0x18);
            out->order = *(u16*)(e + 0x20);
            ExFreePool(buf);
            buf = 0;
            if (out->base && out->size) return 1;
            break;                    /* redacted entry, try the object */
        }
    }
    if (buf) ExFreePool(buf);
    return driver_info_by_name(leaf, out);
}

/* Export lookup inside an already-mapped image.  RtlImageDirectoryEntryToData
 * gives the export directory; the arrays are validated against the image size
 * before any RVA is dereferenced, so a malformed or truncated image cannot
 * turn a diagnostic request into a fault. */
static u64 image_export(void* base, u32 size, const char* want) {
    typedef void* (*DIR_ENTRY)(void*, u8, u16, u32*);
    DIR_ENTRY idt = (DIR_ENTRY)ntos_export(L"RtlImageDirectoryEntryToData");
    u8* dir;
    u32 dsz = 0, n, nf, names, funcs, ords, i;
    if (!idt || !base || !want || size < 0x1000) return 0;
    dir = (u8*)idt(base, 1, 0 /* IMAGE_DIRECTORY_ENTRY_EXPORT */, &dsz);
    if (!dir || dsz < 0x28) return 0;
    n  = *(u32*)(dir + 0x18);
    nf = *(u32*)(dir + 0x14);
    names = *(u32*)(dir + 0x20);
    funcs = *(u32*)(dir + 0x1C);
    ords  = *(u32*)(dir + 0x24);
    if (!n || n > 0x10000u || !nf) return 0;
    if (names >= size || funcs >= size || ords >= size) return 0;
    if (n > (size - names) / 4 || n > (size - ords) / 2 ||
        nf > (size - funcs) / 4) return 0;
    for (i = 0; i < n; ++i) {
        u32 nrva = *(u32*)((u8*)base + names + (u64)i * 4);
        const char* s;
        u32 k = 0, frva;
        u16 ord;
        if (nrva >= size) return 0;
        s = (const char*)base + nrva;
        while (k < 64 && s[k] && want[k] && s[k] == want[k]) ++k;
        if (k == 64 || s[k] || want[k]) continue;
        ord = *(u16*)((u8*)base + ords + (u64)i * 2);
        if (ord >= nf) return 0;
        frva = *(u32*)((u8*)base + funcs + (u64)ord * 4);
        if (frva >= size) return 0;
        return (u64)base + frva;
    }
    return 0;
}

/* Resolve SSDT[index] through KeServiceDescriptorTable.  On x64 the entry is
 * (relative offset << 4) | stack argument count, so the target is
 * table + ((long)entry >> 4).  The candidate descriptor is accepted only when
 * the decoded function matches the expected prologue, which also proves the
 * table was decoded correctly. */
static int ssdt_function(u32 ssn, const u8* pro, u32 n, u64* out) {
    void* base = ntos_base();
    u32 size, lf, nsec, si;
    u8* b = (u8*)base;
    if (!base) return 0;
    size = pe_size(base);
    if (!size) return 0;
    lf = *(u32*)(b + 0x3C);
    nsec = *(u16*)(b + lf + 0x06);
    {
        u16 opt = *(u16*)(b + lf + 0x14);
        u8* sec = b + lf + 0x18 + opt;
        for (si = 0; si < nsec && si < 16; ++si, sec += 0x28) {
            u32 va = *(u32*)(sec + 0x0C);
            u32 vs = *(u32*)(sec + 0x08);
            u32 ch = *(u32*)(sec + 0x24);
            u32 off;
            if (!(ch & 0x80000000u)) continue;     /* writable data only */
            if (!vs || va + vs > size) continue;
            for (off = 0; off + 0x20 <= vs; off += 8) {
                u64 tbl = *(u64*)(b + va + off);
                u32 lim = *(u32*)(b + va + off + 0x10);
                u64 par = *(u64*)(b + va + off + 0x18);
                u32 ent;
                long rel;
                u64 fn;
                if (!in_image(base, size, tbl) || (tbl & 3)) continue;
                if (lim < 0x100 || lim > 0x1000 || ssn >= lim) continue;
                if (par && !in_image(base, size, par)) continue;
                ent = *(u32*)(tbl + (u64)ssn * 4);
                rel = (long)ent >> 4;
                fn = tbl + (long long)rel;
                if (!in_image(base, size, fn)) continue;
                if (!eq((void*)fn, pro, n)) continue;
                *out = fn;
                return 1;
            }
        }
    }
    return 0;
}

/* The name and GUID pointers are arguments of the query itself: the routine
 * reads both immediately after this detour returns, so they are mapped in
 * this context by construction.  MmIsAddressValid is deliberately *not* used
 * here: on this build it answers FALSE for the caller's UNICODE_STRING and
 * name buffer (a kernel stack / user frame seen from the worker), which made
 * every Boot0000 query fall through the "wrong name" branch while the raw
 * dump plainly showed "Boot0000".  The shape test is a positive test on the
 * string, not on the page tables. */
static int efi_name_boot(USTR* n) {
    static const wchar want[8] = { 'B','o','o','t','0','0','0','0' };
    u32 i;
    if (!n || n->Length != 16 || !n->Buffer) return 0;
    for (i = 0; i < 8; ++i) {
        wchar c = n->Buffer[i];
        if (c >= 'a' && c <= 'z') c = (wchar)(c - 32);
        if (c != want[i]) return 0;
    }
    return 1;
}

static int efi_guid_is_global(void* g) {
    return g && eq(g, g_efi_global_guid, 16);
}

/* Bit-preserving integer-to-pointer view.  The detour must forward the
 * fourth/fifth arguments exactly as they arrived, whether they are a length
 * pointer or a value. */
static void* u64ptr(u64 v) { void* p; copy(&p, &v, 8); return p; }

/* Offset of the Media Device Path HD() node (type 4, subtype 1, length 0x2A)
 * inside a returned EFI_LOAD_OPTION.  The node's partition GUID sits at
 * node+0x18.  The description that precedes the node is NUL-terminated UTF-16
 * and its length varies with the boot entry's label, so a fixed 0x48 is only
 * right for the default "Windows Boot Manager" text; scanning for the node is
 * correct for any label.  Returns 0xFFFFFFFF when absent. */
static u32 efi_node_off(const u8* p, u32 n) {
    u32 i, lim = n < 0x100 ? n : 0x100;
    if (!p) return 0xFFFFFFFFu;
    for (i = 0; i + 0x28 <= lim; ++i)
        if (p[i] == 0x04 && p[i + 1] == 0x01 && p[i + 2] == 0x2A)
            return i;
    return 0xFFFFFFFFu;
}

/* Rewrite the GPT partition GUID inside a returned Boot0000 device path.
 * Returns 1 when the buffer was changed.  Every check is a positive test on
 * the reply shape, so a caller whose ABI differs (or a buffer that is really
 * a length value) is left alone. */
static int efi_rewrite(USTR* name, void* guid, void* value, u32 n) {
    u8* p = (u8*)value;
    u32 i, hits = 0, first = 0xFFFFFFFFu;
    int named, first_seen;
    g_efi_last.armed = g_efi_armed ? 1u : 0u;
    g_efi_last.named = 0;
    g_efi_last.guid_ok = 0;
    g_efi_last.old_set = g_efi_old_set ? 1u : 0u;
    g_efi_last.name_len = name ? name->Length : 0;
    g_efi_last.n = n;
    g_efi_last.hits = 0;
    g_efi_last.off = 0xFFFFFFFFu;
    if (!g_efi_armed) return 0;
    /* The name identifies the fast path, but the rewrite itself is keyed on
     * the EAC firmware GUID plus the exact 16-byte value the host captured
     * before arming.  A query for any other EAC variable therefore never
     * reaches the substitution, and a Boot0000 read is recognised even if the
     * caller built the name differently. */
    first_seen = (g_diag.efi_seen == 0);
    named = efi_name_boot(name);
    g_efi_last.named = named ? 1u : 0u;
    ++g_diag.efi_seen;
    if (named) ++g_diag.efi_named;
    if (first_seen) {
        /* Record the first query after arming, whatever it is.  efi_len is
         * the UNICODE_STRING Length, efi_n is a flag set: bit 0 the name
         * matched Boot0000, bit 1 MmIsAddressValid accepted the header
         * pointer, bit 2 the same for the name buffer.  Together with the
         * raw name dump this separates "the detour is not on this path"
         * from "it is, but the argument shape differs". */
        g_diag.efi_len = name ? name->Length : 0;
        g_diag.efi_n = (u32)(named ? 1u : 0u) |
                       (u32)((name && MmIsAddressValid(name)) ? 2u : 0u) |
                       (u32)((name && name->Buffer &&
                              MmIsAddressValid(name->Buffer)) ? 4u : 0u);
        if (name) {
            copy(g_diag.efi_name, name, 16);
            if (name->Buffer) copy(g_diag.efi_name + 16, name->Buffer, 16);
        }
    }
    if (!p) { if (first_seen) g_diag.efi_rsn = 4; return 0; }
    g_efi_last.guid_ok = efi_guid_is_global(guid) ? 1u : 0u;
    if (!g_efi_last.guid_ok) { if (first_seen) g_diag.efi_rsn = 3; return 0; }
    if (!n || n > 0x400) n = 0x100;
    g_efi_last.n = n;
    if (first_seen) {
        u32 k, m = n < (u32)sizeof g_diag.efi_buf ? n
                                                   : (u32)sizeof g_diag.efi_buf;
        g_diag.efi_rsn = 0;
        g_diag.efi_off = 0xFFFFFFFFu;
        for (k = 0; k < m; ++k) g_diag.efi_buf[k] = p[k];
    }
    /* Preferred: locate the exact 16 bytes the host read before arming.  That
     * value is in this buffer by construction, so no assumption about the
     * LOAD_OPTION header size or the description length is needed. */
    if (g_efi_old_set && !eq(g_efi_old, g_efi_guid, 16)) {
        for (i = 0; i + 16 <= n; ++i) {
            if (p[i] != g_efi_old[0] || !eq(p + i, g_efi_old, 16)) continue;
            copy(p + i, g_efi_guid, 16);
            if (!eq(p + i, g_efi_guid, 16)) {
                /* The store did not take (read-only reply mapping).  Put the
                 * original back so the reply is not half-rewritten and do not
                 * count it; the caller must never report SPOOFED on a write
                 * that cannot be read back. */
                copy(p + i, g_efi_old, 16);
                if (first_seen) g_diag.efi_rsn = 6;
                i += 15;
                continue;
            }
            if (!hits) first = i;
            ++hits;
            i += 15;
            if (hits >= 4) break;
        }
    }
    /* Fallback for a cold read that could not capture the old value: find the
     * Media HD() node itself anywhere in the first 0x100 bytes and rewrite the
     * GPT GUID at node+0x18.  The node is unique in a load option and cannot
     * collide with the UTF-16 description, so this does not depend on the
     * description length either.  Without a captured value this is only done
     * for a query whose name is Boot0000, so no other variable can be
     * rewritten on a node-shape coincidence. */
    if (!hits && (!g_efi_old_set || named)) {
        u32 off = efi_node_off(p, n);
        if (off != 0xFFFFFFFFu) {
            u32 at = off + 0x18;
            copy(p + at, g_efi_guid, 16);
            if (eq(p + at, g_efi_guid, 16)) {
                first = at;
                hits = 1;
            } else if (first_seen) {
                g_diag.efi_rsn = 6;
            }
        }
    }
    if (hits) g_diag.efi_off = first;
    if (!hits && first_seen) g_diag.efi_rsn = 5;
    g_efi_last.hits = hits;
    g_efi_last.off = hits ? first : 0xFFFFFFFFu;
    return hits ? 1 : 0;
}

/* Exported wrapper: the documented five-parameter form, everything forwarded
 * verbatim so a caller that inspects the length/attributes still works. */
static ntstatus efi_hook_ex(USTR* name, void* guid, void* value, u32* len,
                            u32* attr) {
    EFI_HOOK* h = &g_efi[EFI_HOOK_EX];
    EFI_QUERY_FN orig = (EFI_QUERY_FN)h->tramp;
    ntstatus st;
    u32 n = 0;
    ++h->calls;
    if (!orig) return STATUS_UNSUCCESSFUL;
    st = orig(name, guid, value, len, attr);
    if (NT_SUCCESS(st)) {
        /* The fourth parameter is the PULONG the routine has just written the
         * real size to; the caller supplied it, so it is mapped here.  The
         * page-table test is not used (MmIsAddressValid answers FALSE for the
         * caller's own frame on this build). */
        if (len && !((u64)len & 3)) n = *len;
        h->patches += (u32)efi_rewrite(name, guid, value, n);
    }
    return st;
}

/* Internal system-call worker: the fourth and fifth arguments are passed
 * through as opaque 64-bit values, so whichever form the caller used survives
 * the detour unchanged.  The worker's own prototype is five parameters wide
 * (NtQuerySystemEnvironmentValueEx), so that is exactly what is forwarded; the
 * resumption point is the byte after the displaced prologue. */
static ntstatus efi_hook_nt(USTR* name, void* guid, void* value, u64 len,
                            u64 attr) {
    EFI_HOOK* h = &g_efi[EFI_HOOK_NT];
    EFI_QUERY_FN orig = (EFI_QUERY_FN)h->tramp;
    ntstatus st;
    ++h->calls;
    if (!orig) return STATUS_UNSUCCESSFUL;
    st = orig(name, guid, value, (u32*)u64ptr(len), (u32*)u64ptr(attr));
    if (NT_SUCCESS(st)) {
        /* This worker is the system-call implementation, so the fourth
         * argument is the same PULONG the Ex export takes, not a length
         * value.  It was just written by the routine and is mapped in the
         * caller's context; read it directly.  A misaligned or NULL argument
         * leaves the length at 0 and the rewrite uses its bounded window. */
        u32 n = 0;
        if (len && !(len & 3)) n = *(u32*)u64ptr(len);
        h->patches += (u32)efi_rewrite(name, guid, value, n);
    }
    return st;
}

/* Decode one SSDT entry.  On x64 an entry is (relative offset << 4) | stack
 * argument count, so the target is table + ((long)entry >> 4). */
static u64 ssdt_decode(u64 tbl, u32 ssn) {
    u32 ent = *(u32*)(tbl + (u64)ssn * 4);
    return tbl + (long long)((long)ent >> 4);
}

/* Validate a KSERVICE_TABLE_DESCRIPTOR candidate.  Entry 0x36 must decode into
 * ntoskrnl and carry an accepted NtQuerySystemInformation prologue; that single
 * test rejects a shadow/filter descriptor whose Base is zero, a win32k table,
 * or a stale pointer, and it is what proves the entry encoding. */
static int ssdt_descriptor(u64 d, u32 ssn, u64* out) {
    void* base = ntos_base();
    u32 size = pe_size(base);
    u32 j, lim, np = (u32)(sizeof g_prologues / sizeof g_prologues[0]);
    u64 tbl, fn;
    if (!base || !size) return 0;
    if (!in_image(base, size, d) || (d & 7)) return 0;
    if (!MmIsAddressValid((void*)d) || !MmIsAddressValid((void*)(d + 0x18)))
        return 0;
    tbl = *(u64*)d;
    if (!in_image(base, size, tbl) || (tbl & 3)) return 0;
    lim = *(u32*)(d + 0x10);
    if (lim <= 0x36 || lim > 0x4000) {
        lim = *(u32*)(d + 0x8);          /* older layout: Limit at +8 */
        if (lim <= 0x36 || lim > 0x4000) return 0;
    }
    if (ssn >= lim) return 0;
    fn = ssdt_decode(tbl, 0x36);
    if (!in_image(base, size, fn) || fn == tbl) return 0;
    for (j = 0; j < np; ++j)
        if (eq((void*)fn, g_prologues[j].b, g_prologues[j].len)) break;
    if (j == np) return 0;
    fn = ssdt_decode(tbl, ssn);
    if (!in_image(base, size, fn) || fn == tbl ||
        !MmIsAddressValid((void*)fn)) return 0;
    *out = fn;
    return 1;
}

/* Resolve a system-call service through the runtime SSDT.  KeServiceDescriptorTable
 * is not exported and its storage is zero on disk, so the descriptor has to be
 * located in the code that populates it.  Current builds write the *native*
 * descriptor with three absolute rip-relative stores (Base, Limit, Number);
 * older builds and the win32k shadow table use a `lea` to the descriptor
 * array.  Both shapes are tried on the exported KeAddSystemServiceTable, and a
 * candidate is accepted only through ssdt_descriptor. */
static u64 ssdt_lookup(u32 ssn, const u8* pro, u32 n) {
    void* base = ntos_base();
    u32 size = pe_size(base);
    u8* p;
    u32 i;
    u64 fn = 0;
    if (!base || !size) return 0;
    p = (u8*)ntos_export(L"KeAddSystemServiceTable");
    if (!p || !in_image(base, size, (u64)p)) return 0;
    for (i = 0; i + 7 <= 0x140; ++i) {
        u64 d;
        /* lea r64, [rip + disp32] */
        if (p[i] == 0x48 && p[i + 1] == 0x8D && (p[i + 2] & 0xC7) == 0x05) {
            d = (u64)(p + i + 7) + (long long)*(int*)(p + i + 3);
            if (ssdt_descriptor(d, ssn, &fn) ||
                ssdt_descriptor(d + 0x20, ssn, &fn))
                break;
        }
        /* mov qword [rip + disp32], r10: the native descriptor's Base store.
         * The 24H2 image uses this instead of a lea for KeServiceDescriptorTable,
         * which is why the class-0x4C detour never armed with the lea-only
         * search. */
        if (p[i] == 0x4C && p[i + 1] == 0x89 && p[i + 2] == 0x15) {
            d = (u64)(p + i + 7) + (long long)*(int*)(p + i + 3);
            if (ssdt_descriptor(d, ssn, &fn)) break;
        }
    }
    if (!fn) return 0;
    if (pro && !eq((void*)fn, pro, n)) return 0;
    return fn;
}

static u64 efi_target(u32 idx) {
    u64 t;
    if (idx == EFI_HOOK_EX) {
        t = ntos_export(L"ExGetFirmwareEnvironmentVariable");
        if (!t) g_efi[idx].stage = ST_EFI_NOEXP;
        return t;
    }
    /* NtQuerySystemEnvironmentValueEx is not exported; its implementation is
     * reached through the SSDT.  The old signature scan matched
     * ExSetFirmwareEnvironmentVariable by mistake (same prologue prefix), so
     * the SSN is resolved from the exported Zw stub and the SSDT entry is
     * used.  A null result means the Ex query hook already covers the
     * syscall (see do_efi): never fall back to a content scan. */
    {
        u32 ssn = 0;
        if (!nt_efi_ssn(&ssn)) { g_efi[idx].stage = ST_EFI_NOEXP; return 0; }
        t = ssdt_lookup(ssn, 0, 0);
    }
    if (!t) g_efi[idx].stage = ST_EFI_NOEXP;
    return t;
}

static int efi_install(u32 idx, void* hookfn) {
    EFI_HOOK* h = &g_efi[idx];
    u64 target;
    const PROLOGUE* pro = 0;
    u32 pi, ncand, len;
    long rel;
    long long d;
    u8* tramp;
    u8 patch[8];

    if (h->installed) return 1;
    h->stage = ST_EFI_NOP;
    target = efi_target(idx);
    if (!target) return 0;
    h->target = target;
    ncand = (u32)(sizeof g_prologues / sizeof g_prologues[0]);
    for (pi = 0; pi < ncand; ++pi) {
        if (eq((void*)target, g_prologues[pi].b, g_prologues[pi].len)) {
            pro = &g_prologues[pi];
            break;
        }
    }
    if (!pro) { h->stage = ST_EFI_NOPRO; return 0; }
    len = pro->len;
    /* The reader sits in the pageable section; touch it so the page is
     * resident and MmGetPhysicalAddress below maps the real bytes. */
    (void)*(volatile u8*)target;

    d = (long long)((u8*)hookfn) - (long long)((u8*)target + 5);
    if (d < -2147483647LL - 1 || d > 2147483647LL) {
        h->stage = ST_EFI_FAR;
        return 0;
    }
    rel = (long)d;

    tramp = (u8*)ExAllocatePoolWithTag(0, 0x40, 0x46524652u);
    if (!tramp) { h->stage = ST_EFI_NOPOOL; return 0; }
    copy(tramp, pro->b, len);
    tramp[len] = 0xFF;
    tramp[len + 1] = 0x25;
    tramp[len + 2] = tramp[len + 3] = 0;
    tramp[len + 4] = tramp[len + 5] = 0;
    *(u64*)(tramp + len + 6) = target + len;

    patch[0] = 0xE9;
    copy(patch + 1, &rel, 4);
    for (pi = 5; pi < len; ++pi) patch[pi] = 0x90;

    if (!eq((void*)target, pro->b, len)) {
        ExFreePool(tramp);
        h->stage = ST_EFI_DRIFT;
        return 0;
    }
    /* The jump goes into the page through a cached MDL alias; the previous
     * physical-alias write never became visible to the instruction fetcher. */
    if (!text_write(target, patch, len)) {
        ExFreePool(tramp);
        h->stage = ST_EFI_NOWRITE;
        return 0;
    }

    zero(&h->orig, sizeof h->orig);
    zero(&h->patched, sizeof h->patched);
    copy(h->orig, pro->b, len);
    copy(h->patched, patch, len);
    h->len = len;
    h->tramp = tramp;
    h->installed = 1;
    h->stage = ST_EFI_OK;
    return 1;
}

static void efi_uninstall(void) {
    u32 i;
    for (i = 0; i < EFI_HOOKS; ++i) {
        EFI_HOOK* h = &g_efi[i];
        if (h->installed && h->len) {
            /* Restore only when our own jump is still there; a chained hook
             * must keep the byte it installed. */
            if (eq((void*)h->target, h->patched, h->len))
                (void)text_write(h->target, h->orig, h->len);
            if (h->tramp) ExFreePool(h->tramp);
        }
    }
    zero(g_efi, sizeof g_efi);
    g_efi_armed = 0;
    g_efi_old_set = 0;
}

static int efi_active(void) {
    return g_efi[0].installed || g_efi[1].installed;
}

/* Read Boot0000 with the driver's own kernel credentials and hand the first
 * 16 bytes of the partition GUID back through the reply.  NtQuerySystemEnvironmentValueEx
 * and ExGetFirmwareEnvironmentVariable take the same (name, guid, buffer,
 * length-pointer, attributes-pointer) shape, so whichever detour is installed
 * (or the export as a fallback) is called through one prototype.  A NULL
 * length pointer would make the kernel write through a bogus address, which is
 * exactly what the old value-form call did. */
static ntstatus efi_driver_read(REP* r) {
    wchar nm[] = { 'B','o','o','t','0','0','0','0', 0 };
    USTR us;
    u8 buf[512];
    u32 need = (u32)sizeof buf, attr = 0;
    u32 c0, c1;
    u64 target;
    ntstatus st;
    u64 lo = 0, hi = 0;
    int via_nt = 0;

    us.Length = 16;
    us.MaximumLength = 18;
    us.Buffer = nm;
    zero(buf, sizeof buf);
    c0 = g_efi[0].calls;
    c1 = g_efi[1].calls;
    /* Prefer the Ex export: its five-argument prototype is the documented one,
     * so a kernel call from this image is well defined and does not depend on
     * the system-call entry path. */
    if (g_efi[EFI_HOOK_EX].installed && g_efi[EFI_HOOK_EX].target) {
        target = g_efi[EFI_HOOK_EX].target;
    } else if (g_efi[EFI_HOOK_NT].installed && g_efi[EFI_HOOK_NT].target) {
        target = g_efi[EFI_HOOK_NT].target;
        via_nt = 1;
    } else {
        target = ntos_export(L"ExGetFirmwareEnvironmentVariable");
        if (!target) { r->stage = ST_EFI_NOEXP; return STATUS_NOT_FOUND; }
    }
    st = ((EFI_QUERY_FN)(void*)target)(&us, (void*)g_efi_global_guid, buf,
                                       &need, &attr);
    r->reserved = need;
    /* done = how many hook bodies this one call actually entered:
     * bit 0-7 the system-call worker, bit 8-15 the Ex export. */
    r->done = (((g_efi[0].calls - c0) & 0xFFu) << 8) |
              ((g_efi[1].calls - c1) & 0xFFu);
    if (!NT_SUCCESS(st)) { r->stage = (u32)st; return st; }
    {
        u32 off = efi_node_off(buf, need < (u32)sizeof buf ? need
                                                        : (u32)sizeof buf);
        if (off == 0xFFFFFFFFu || off + 0x28 > (u32)sizeof buf) {
            r->stage = 0x57;
            return STATUS_INVALID_PARAMETER;
        }
        copy(&lo, buf + off + 0x18, 8);
        copy(&hi, buf + off + 0x20, 8);
    }
    r->hits = lo;
    r->blocks = hi;
    /* Reply-carried Boot0000 diagnostics (the shared block proved ambiguous
     * for this op): length packs the last rewrite decision, physical packs the
     * match offset and the name length. */
    r->length = (g_efi_last.n & 0xFFFFu) |
                (g_efi_last.hits << 16) |
                ((g_efi_last.named ? 1u : 0u) << 20) |
                ((g_efi_last.guid_ok ? 1u : 0u) << 21) |
                ((g_efi_last.armed ? 1u : 0u) << 22) |
                ((g_efi_last.old_set ? 1u : 0u) << 23) |
                ((via_nt ? 1u : 0u) << 24);
    r->physical = ((u64)(g_efi_last.off & 0xFFFFu) << 32) |
                  (g_efi_last.name_len & 0xFFFFu);
    r->stage = ST_EFI_OK;
    return STATUS_SUCCESS;
}

static ntstatus do_efi(const EFI_HDR* h, REP* r) {
    u32 installed, hits = 0, calls = 0, i, sel;
    zero(&g_diag, sizeof g_diag);
    if (h->enable == 6) {
        /* Read the variable through the driver and return the GUID. */
        g_diag.nt_rva = g_nt_rva;
        copy(g_diag.nt_pro, g_nt_pro, sizeof g_nt_pro);
        return efi_driver_read(r);
    }
    if (h->enable == 7) {
        /* Isolated rewrite self-test: build a minimal LOAD_OPTION-like block
         * that carries the armed old GUID at the HD-node position and run the
         * same efi_rewrite the hooks use.  It proves the match logic without
         * depending on any caller or firmware layout, so a failing end-to-end
         * read can be attributed to the arguments rather than the search. */
        wchar nm[] = { 'B','o','o','t','0','0','0','0', 0 };
        USTR us;
        u8 tmp[0x100];
        u32 hits;
        u64 lo = 0, hi = 0;
        us.Length = 16;
        us.MaximumLength = 18;
        us.Buffer = nm;
        zero(tmp, sizeof tmp);
        tmp[0] = 1;                       /* LOAD_OPTION_ACTIVE          */
        tmp[4] = 0x60;                    /* plausible FilePathListLength */
        tmp[0x30] = 4; tmp[0x31] = 1; tmp[0x32] = 0x2A;
        tmp[0x34] = 0x2A; tmp[0x35] = 0;
        if (g_efi_old_set) copy(tmp + 0x48, g_efi_old, 16);
        hits = (u32)efi_rewrite(&us, (void*)g_efi_global_guid, tmp, 0x100);
        copy(&lo, tmp + 0x48, 8);
        copy(&hi, tmp + 0x50, 8);
        r->hits = lo;
        r->blocks = hi;
        r->length = hits;
        r->reserved = g_efi_last.n;
        r->physical = ((u64)(g_efi_last.off & 0xFFFFu) << 32) |
                      (g_efi_last.name_len & 0xFFFFu);
        r->done = (g_efi_last.named ? 1u : 0u) |
                  ((g_efi_last.guid_ok ? 1u : 0u) << 1) |
                  ((g_efi_last.armed ? 1u : 0u) << 2) |
                  ((g_efi_last.old_set ? 1u : 0u) << 3);
        r->stage = ST_EFI_OK;
        return STATUS_SUCCESS;
    }
    if (h->enable == 2) {
        /* Probe only: report the detour state, change nothing.  The counters
         * are split per hook so the host can say which one actually ran:
         * hits = ex.patches << 32 | nt.patches, blocks = ex.calls << 32 |
         * nt.calls, reserved = ex.stage << 8 | nt.stage, done = the image
         * offset of the detoured query target (0x9E4020 = ExGet..., any
         * other value = the SSDT implementation, 0 = none). */
        installed = (g_efi[0].installed ? 1u : 0u) + (g_efi[1].installed ? 1u : 0u);
        r->stage = installed ? ST_EFI_OK : ST_EFI_NOP;
        r->hits = ((u64)g_efi[0].patches << 32) | g_efi[1].patches;
        r->blocks = ((u64)g_efi[0].calls << 32) | g_efi[1].calls;
        r->length = installed;
        {
            u64 t = (g_efi[EFI_HOOK_NT].installed && g_efi[EFI_HOOK_NT].target)
                        ? g_efi[EFI_HOOK_NT].target
                        : g_efi[EFI_HOOK_EX].target;
            void* b = ntos_base();
            r->physical = t;
            r->done = (t && b) ? (u32)(t - (u64)b) : 0;
        }
        r->reserved = ((u32)g_efi[0].stage << 8) | (u32)g_efi[1].stage;
        return installed ? STATUS_SUCCESS : STATUS_NOT_FOUND;
    }
    if (h->enable) {
        /* reserved[0] selects which detours to install (diagnostics): 0 both,
         * 1 Ex only, 2 system-call worker only, 3 none. */
        sel = h->reserved[0];
        copy(g_efi_guid, h->guid, 16);
        copy(g_efi_old, h->old, 16);
        g_efi_old_set = 0;
        for (i = 0; i < 16; ++i) if (g_efi_old[i]) { g_efi_old_set = 1; break; }
        g_efi_armed = 1;
        if (sel != 1 && sel != 3)
            efi_install(EFI_HOOK_EX, (void*)efi_hook_ex);
        if (sel != 2 && sel != 3) {
            u64 nt_t = efi_target(EFI_HOOK_NT);
            if (nt_t) {
                void* b = ntos_base();
                g_nt_rva = b ? (u32)(nt_t - (u64)b) : 0;
                copy(g_nt_pro, (void*)nt_t, sizeof g_nt_pro);
            }
            if (!nt_t) {
                g_efi[EFI_HOOK_NT].stage = ST_EFI_NOEXP;
            } else if (nt_t == g_efi[EFI_HOOK_EX].target &&
                       g_efi[EFI_HOOK_EX].installed) {
                /* The SSDT entry *is* the exported query: the Ex detour
                 * already rewrites the syscall, so a second jump at the same
                 * address would only corrupt the first one. */
                g_efi[EFI_HOOK_NT].target = nt_t;
                g_efi[EFI_HOOK_NT].stage = ST_EFI_COVERED;
            } else {
                efi_install(EFI_HOOK_NT, (void*)efi_hook_nt);
            }
        }
        g_diag.nt_rva = g_nt_rva;
        copy(g_diag.nt_pro, g_nt_pro, sizeof g_nt_pro);
        if (!g_efi[0].installed && !g_efi[1].installed) {
            g_efi_armed = 0;
            r->stage = g_efi[EFI_HOOK_NT].stage;
            r->hits = 0;
            r->blocks = 0;
            r->length = 0;
            r->physical = g_efi[EFI_HOOK_NT].target;
            r->reserved = g_efi[EFI_HOOK_EX].stage;
            return STATUS_NOT_FOUND;
        }
    } else {
        efi_uninstall();
    }
    installed = (g_efi[0].installed ? 1u : 0u) + (g_efi[1].installed ? 1u : 0u);
    for (i = 0; i < EFI_HOOKS; ++i) {
        hits += g_efi[i].patches;
        calls += g_efi[i].calls;
    }
    r->stage = ST_EFI_OK;
    r->hits = hits;
    r->blocks = calls;
    r->length = installed;
    r->physical = g_efi[EFI_HOOK_NT].target;
    r->reserved = g_efi[EFI_HOOK_NT].installed ? ST_EFI_OK
                                               : g_efi[EFI_HOOK_NT].stage;
    return STATUS_SUCCESS;
}

/* ---- G7: ACPI OEM identifiers ------------------------------------------ */
static const u8 acpi_xsdt[4] = { 'X','S','D','T' };
static const u8 acpi_rsdt[4] = { 'R','S','D','T' };
static const u8 acpi_facp[4] = { 'F','A','C','P' };
static const u8 acpi_dsdt[4] = { 'D','S','D','T' };

static u32 acpi_sum(const u8* p, u32 n) {
    u32 i, s = 0;
    for (i = 0; i < n; ++i) s += p[i];
    return s;
}

static u64 acpi_rsdp(void) {
    static const u64 starts[3] = { 0xE0000ull, 0x9F000ull, 0ull };
    static const u32 spans[3] = { 0x20000u, 0x1000u, 0x1000u };
    u32 i;
    for (i = 0; i < 3; ++i) {
        void* mb = 0;
        u64 ml = 0;
        u8* m = map_phys_span(starts[i], spans[i], &mb, &ml);
        u32 off;
        if (!m) continue;
        for (off = 0; off + 20 <= spans[i]; off += 16) {
            u8* e = m + off;
            if (e[0] == 'R' && e[1] == 'S' && e[2] == 'D' && e[3] == ' ' &&
                e[4] == 'P' && e[5] == 'T' && e[6] == 'R' && e[7] == ' ' &&
                (acpi_sum(e, 20) & 0xFFu) == 0) {
                u64 pa = starts[i] + off;
                MmUnmapIoSpace(mb, ml);
                return pa;
            }
        }
        MmUnmapIoSpace(mb, ml);
    }
    return 0;
}

static int acpi_probe(u64 pa, const u8* sig, u32* len) {
    void* mb = 0;
    u64 ml = 0;
    u8* t;
    u32 l;
    if (!pa) return 0;
    t = map_phys_span(pa, 36, &mb, &ml);
    if (!t) return 0;
    if (!eq(t, sig, 4)) { MmUnmapIoSpace(mb, ml); return 0; }
    l = *(u32*)(t + 4);
    MmUnmapIoSpace(mb, ml);
    if (l < 36 || l > 0x100000u) return 0;
    if (len) *len = l;
    return 1;
}

static u64 acpi_walk(u64 sdt_pa, int xsdt, const u8* sig, u32* len) {
    void* mb = 0;
    u64 ml = 0;
    u8* t;
    u32 l, n, i;
    if (!acpi_probe(sdt_pa, xsdt ? acpi_xsdt : acpi_rsdt, &l)) return 0;
    t = map_phys_span(sdt_pa, l, &mb, &ml);
    if (!t) return 0;
    n = (l - 36) / (xsdt ? 8u : 4u);
    if (n > 4096u) n = 4096u;
    for (i = 0; i < n; ++i) {
        u64 e = xsdt ? *(u64*)(t + 36 + (u64)i * 8)
                     : (u64)*(u32*)(t + 36 + (u64)i * 4);
        u32 el = 0;
        if (e && acpi_probe(e, sig, &el)) {
            MmUnmapIoSpace(mb, ml);
            if (len) *len = el;
            return e;
        }
    }
    MmUnmapIoSpace(mb, ml);
    return 0;
}

/* DSDT is not listed in the XSDT/RSDT; the FADT points at it. */
static u64 acpi_dsdt_pa(u64 xsdt, u64 rsdt, u32* len) {
    u32 flen = 0;
    u64 f = 0;
    void* mb = 0;
    u64 ml = 0;
    u8* t;
    u64 d = 0;
    if (xsdt) f = acpi_walk(xsdt, 1, acpi_facp, &flen);
    if (!f && rsdt) f = acpi_walk(rsdt, 0, acpi_facp, &flen);
    if (!f) return 0;
    t = map_phys_span(f, flen, &mb, &ml);
    if (!t) return 0;
    if (flen >= 0x94) d = *(u64*)(t + 0x8C);      /* X_DSDT */
    if (!d && flen >= 0x2C) d = *(u32*)(t + 0x28); /* DSDT */
    MmUnmapIoSpace(mb, ml);
    if (!d || !acpi_probe(d, acpi_dsdt, len)) return 0;
    return d;
}

static u64 acpi_locate(const u8* sig, u32* len) {
    u64 rsdp = acpi_rsdp();
    u64 xsdt = 0, rsdt = 0;
    void* mb = 0;
    u64 ml = 0;
    u8* r;
    if (!rsdp) return 0;
    r = map_phys_span(rsdp, 36, &mb, &ml);
    if (!r) return 0;
    if (r[15] >= 2) xsdt = *(u64*)(r + 0x18);
    rsdt = *(u32*)(r + 0x10);
    MmUnmapIoSpace(mb, ml);
    if (eq(sig, acpi_dsdt, 4)) return acpi_dsdt_pa(xsdt, rsdt, len);
    if (xsdt) {
        u64 p = acpi_walk(xsdt, 1, sig, len);
        if (p) return p;
    }
    if (rsdt) return acpi_walk(rsdt, 0, sig, len);
    return 0;
}

/* Replacement headers published to the firmware-table detour, declared here
 * because the physical pass below fills them in and arms the detour.  The hook
 * bodies themselves live after this function. */
#define ACPI_WANT_MAX 8
typedef struct { u8 sig[4]; u8 old[36]; u8 hdr[36]; } ACPI_WANT;
typedef struct {
    u64 target;
    u8  orig[8];
    u8  patched[8];
    u32 len;
    u8* tramp;
    u32 installed;
    volatile u32 calls;
    volatile u32 patches;
} ACPI_HOOK;
static ACPI_WANT g_acpi_want[ACPI_WANT_MAX];
static u32 g_acpi_want_n;
static ACPI_HOOK g_acpi_hook;
static u32 g_acpi_hook_stage;
static ACPI_HOOK g_acpi_nt_hook;      /* NtQuerySystemInformation class 0x4C */
static u32 g_acpi_nt_stage;
static int acpi_hook_install(void);
static int acpi_nt_install(void);
static void acpi_hook_uninstall(void);
static int acpi_selfcheck(void);

static ntstatus do_acpi(const ACPI_HDR* h, const ACPI_ENT* e, REP* r) {
    u32 i, hits = 0, drift = 0, notfound = 0, found = 0;
    zero(&g_diag, sizeof g_diag);
    if (!h->count || h->count > 16) return STATUS_INVALID_PARAMETER;
    if (!(h->flags & 2u)) {
        /* Publish the replacement headers to the API detour and make sure it
         * is armed before the physical pass runs. */
        g_acpi_want_n = 0;
        for (i = 0; i < h->count && g_acpi_want_n < ACPI_WANT_MAX; ++i) {
            copy(g_acpi_want[g_acpi_want_n].sig, e[i].sig, 4);
            copy(g_acpi_want[g_acpi_want_n].old, e[i].oldhdr, 36);
            copy(g_acpi_want[g_acpi_want_n].hdr, e[i].newhdr, 36);
            ++g_acpi_want_n;
        }
        r->done = (u32)acpi_hook_install();
        /* Bit 5 of done: the class-0x4C path (the user-mode API) is armed. */
        if (acpi_nt_install()) r->done |= 32u;
    }
    for (i = 0; i < h->count; ++i) {
        u32 len = 0;
        u64 pa = acpi_locate(e[i].sig, &len);
        void* mb = 0;
        u64 ml = 0;
        u8* t;
        if (!pa) { ++notfound; continue; }
        ++found;
        t = map_phys_span(pa, len, &mb, &ml);
        if (!t) { ++drift; continue; }
        if (eq(t, e[i].newhdr, 36)) {
            ++hits;                       /* already carrying the new header */
        } else if (eq(t, e[i].oldhdr, 36)) {
            if (h->flags & 1u) {
                ++drift;                  /* check-only: still original */
            } else {
                /* Rewrite the 36-byte header, then rebuild the table-wide
                 * 8-bit checksum: zero byte 9, sum every byte, store the
                 * negative.  ACPI checksums cover the whole table, not the
                 * header alone, so the mapping spans the full length. */
                u32 k, s = 0;
                copy(t, e[i].newhdr, 36);
                t[9] = 0;
                for (k = 0; k < len; ++k) s += t[k];
                t[9] = (u8)(0u - (s & 0xFFu));
                __faststorefence();
                if (acpi_sum(t, len) & 0xFFu) ++drift;   /* verify in place */
                else ++hits;
            }
        } else {
            ++drift;
        }
        MmUnmapIoSpace(mb, ml);
    }
    r->length = found;
    r->hits = hits;
    r->blocks = drift;
    r->physical = g_acpi_hook.target;
    r->reserved = g_acpi_hook_stage;
    if (h->flags & 2u) {
        /* Restore direction: the original headers are back in the physical
         * tables, so disarm the API detour as well. */
        acpi_hook_uninstall();
        r->done = 0;
    } else if (r->done) {
        /* Prove the detour on the path the game actually uses; the check
         * returns 2 for the Nt system-information path, 4 for the export
         * alone, 0 for neither.  Bit 3 and bit 4 report whether the hook body
         * itself ran at all (calls) and whether it rewrote anything
         * (patches) during the checks, which separates "the jump never
         * executed" from "the rewrite did not match". */
        r->done |= (u32)acpi_selfcheck();
        if (g_acpi_hook.calls) r->done |= 8u;
        if (g_acpi_hook.patches) r->done |= 16u;
        if (g_acpi_nt_hook.calls) r->done |= 64u;
        if (g_acpi_nt_hook.patches) r->done |= 128u;
        /* The first four bytes now at the export entry: E9 xx xx xx proves
         * the jump is still in the page when this reply is built. */
        r->blocks = (r->blocks & 0xFFFFFFFFull) |
                    ((u64)(*(u32*)(u64)g_acpi_hook.target) << 32);
    }
    r->reserved = g_acpi_hook_stage | (g_acpi_nt_stage << 8);
    if (!found) { r->stage = ST_ACPI_NOP; return STATUS_NOT_FOUND; }
    if (drift || hits != found) { r->stage = ST_ACPI_DRIFT; return STATUS_UNSUCCESSFUL; }
    r->stage = ST_ACPI_OK;
    return STATUS_SUCCESS;
}

/* ---- G7b: firmware-table detour ---------------------------------------- */
/* NtQuerySystemInformation(SystemFirmwareTableInformation) lands in the
 * exported ExGetSystemFirmwareTable, which builds a *fresh* pool copy of the
 * table on every call.  Rewriting the physical table therefore never reaches
 * GetSystemFirmwareTable, which is what EAC uses.  The export is detoured and
 * the reply copy is rescanned for ACPI headers and rewritten with the same
 * OEM id / table id the physical pass wrote.  The copy belongs to this call,
 * so nothing shared is modified. */

typedef ntstatus (*ACPI_TABLE_FN)(u32 prov, u32 id, void* buf, u32 len,
                                  u32* ret);

static ACPI_WANT* acpi_want_for(const u8* sig) {
    u32 i;
    for (i = 0; i < g_acpi_want_n; ++i)
        if (eq(sig, g_acpi_want[i].sig, 4)) return &g_acpi_want[i];
    return 0;
}

/* Read the DSDT through the exported firmware-table API and check the copy.
 * The export is detoured at this point, so this is the exact path a game's
 * GetSystemFirmwareTable call takes; if the ids here are new the detour is
 * proven, if they are the originals the API copy was not intercepted. */
static int acpi_selfcheck(void) {
    typedef ntstatus (*FN)(u32 prov, u32 id, void* buf, u32 len, u32* ret);
    typedef ntstatus (*QSI)(u32 cls, void* info, u32 len, u32* ret);
    /* ProviderSignature is the compiler's four-char literal value, not the
     * byte-packed text: acpi.sys registers 'ACPI' as 0x41435049, so the block
     * must carry that value or the kernel's provider lookup returns
     * STATUS_NOT_IMPLEMENTED before it ever reaches the table list.  The table
     * id is the raw value EnumSystemFirmwareTables reports ('DSDT' bytes in
     * memory), which is 0x54445344.  The old 0x49504341 provider value made
     * both probes fail this way. */
    const u32 acpi = 0x41435049u;              /* 'ACPI' literal */
    const u32 acpi_swap = 0x49504341u;         /* byte-packed form, fallback */
    const u32 dsdt = 0x54445344u;              /* 'DSDT' enum value */
    FN fn = (FN)ntos_export(L"ExGetSystemFirmwareTable");
    QSI qsi = (QSI)ntos_export(L"ZwQuerySystemInformation");
    u8* buf;
    u32 cap = 0x20000u, need = 0, off, ret = 0, prov;
    ntstatus st;
    int ok = 0;
    if (!g_acpi_hook.installed) return 0;

    /* Zw is the kernel-mode entry to the same Nt function the E9 detour sits
     * on; it is called from the IOCTL thread, so the syscall still lands in
     * the hooked implementation.  Nt direct is only a fallback for a build
     * that stops exporting the Zw alias. */
    if (!qsi) qsi = (QSI)ntos_export(L"NtQuerySystemInformation");
    if (qsi) {
        u32 block = 16 + cap;
        u32 pi;
        buf = (u8*)ExAllocatePoolWithTag(0, block, 0x41435049u);
        if (buf) {
            for (pi = 0; pi < 2 && !ok; ++pi) {
                u32 tries;
                prov = pi ? acpi_swap : acpi;
                for (tries = 0; tries < 2; ++tries) {
                    /* SYSTEM_FIRMWARE_TABLE_INFORMATION: ProviderSignature,
                     * Action, TableID, TableBufferLength, table at +0x10. */
                    zero(buf, block);
                    *(u32*)(buf + 0) = prov;       /* 'ACPI' provider            */
                    *(u32*)(buf + 4) = 1;          /* SystemFirmwareTable_Get    */
                    *(u32*)(buf + 8) = dsdt;       /* TableID                    */
                    *(u32*)(buf + 0xC) = block - 16;
                    ret = 0;
                    st = qsi(0x4Cu /* SystemFirmwareTableInformation */, buf,
                             block, &ret);
                    g_diag.acpi_qst = (u32)st;
                    g_diag.acpi_qlen = block;
                    g_diag.acpi_qret = ret;
                    if ((st == (ntstatus)0xC0000004u ||
                         st == (ntstatus)0xC0000023u) &&
                        ret > block && ret <= 0x100000u) {
                        u8* nb = (u8*)ExAllocatePoolWithTag(0, ret, 0x41435049u);
                        if (!nb) { ExFreePool(buf); buf = 0; break; }
                        ExFreePool(buf);
                        buf = nb;
                        block = ret;
                        continue;             /* retry with the real size */
                    }
                    if (NT_SUCCESS(st)) {
                        u32 used = *(u32*)(buf + 0xC);
                        u32 start = 16, limit;
                        if (used >= 36 && used <= block - start) limit = used;
                        else limit = block - start;
                        g_diag.acpi_qsig = *(u32*)(buf + 16);
                        for (off = 0; off + 36 <= limit; off += 4) {
                            u8* t = buf + start + off;
                            ACPI_WANT* want;
                            if (!eq(t, "DSDT", 4)) continue;
                            want = acpi_want_for(t);
                            if (want && eq(t + 0x0A, want->hdr + 0x0A, 6) &&
                                eq(t + 0x10, want->hdr + 0x10, 8))
                                ok = 2;
                            break;
                        }
                        if (!ok) {
                            /* A build that reports another layout still puts
                             * the table somewhere in this block; scan it. */
                            for (off = 0; off + 36 <= block; off += 4) {
                                u8* t = buf + off;
                                ACPI_WANT* want;
                                if (!eq(t, "DSDT", 4)) continue;
                                want = acpi_want_for(t);
                                if (want && eq(t + 0x0A, want->hdr + 0x0A, 6) &&
                                    eq(t + 0x10, want->hdr + 0x10, 8)) {
                                    ok = 2;
                                    break;
                                }
                            }
                        }
                    }
                    break;
                }
                if (!buf) break;
            }
            if (buf) ExFreePool(buf);
        }
        if (ok) return ok;
    }

    /* Fallback: call the export directly, which proves the detour itself even
     * if the Nt handler takes another route.  Bit 2 reports that weaker
     * result so the host can say exactly where the interception stops. */
    if (!fn) return 0;
    buf = (u8*)ExAllocatePoolWithTag(0, cap, 0x41435049u);
    if (!buf) return 0;
    zero(buf, 64);
    prov = acpi;
    st = fn(prov, dsdt, buf, cap, &need);
    if (st == (ntstatus)0xC0000002u) {
        prov = acpi_swap;
        zero(buf, 64);
        st = fn(prov, dsdt, buf, cap, &need);
    }
    if (st == STATUS_BUFFER_TOO_SMALL && need > cap && need <= 0x400000u) {
        ExFreePool(buf);
        cap = need;
        buf = (u8*)ExAllocatePoolWithTag(0, cap, 0x41435049u);
        if (!buf) return 0;
        zero(buf, 64);
        st = fn(prov, dsdt, buf, cap, &need);
    }
    if (NT_SUCCESS(st) && need >= 36) {
        for (off = 0; off + 36 <= need && off <= 8; off += 4) {
            u8* t = buf + off;
            ACPI_WANT* want;
            if (!eq(t, "DSDT", 4)) continue;
            want = acpi_want_for(t);
            if (want && eq(t + 0x0A, want->hdr + 0x0A, 6) &&
                eq(t + 0x10, want->hdr + 0x10, 8))
                ok = 4;
            break;
        }
    }
    ExFreePool(buf);
    return ok;
}

static u32 acpi_scrub_impl(u8* buf, u32 used, int gated) {
    u32 off = 0, n = 0;
    if (!buf || used < 36) return 0;
    /* The export path can be handed a buffer from any context, so it keeps the
     * page-table test.  The system-information path receives the caller's own
     * output buffer after a successful call: the kernel has just written the
     * whole table there in this very context, so the bytes are mapped and the
     * gate is skipped (MmIsAddressValid is not reliable for user frames seen
     * from a worker). */
    if (gated && (!MmIsAddressValid(buf) || !MmIsAddressValid(buf + used - 1)))
        return 0;
    g_diag.acpi_used = used;
    while (off + 36 <= used) {
        u8* t = buf + off;
        ACPI_WANT* w = acpi_want_for(t);
        u32 tl = *(u32*)(t + 4);
        if (w) {
            u32 i, s = 0, sum = 0;
            /* A matched signature is recorded once, so a later call that the
             * scrub did not touch cannot hide the reason the first one was
             * dropped. */
            if (!g_diag.acpi_sig) {
                g_diag.acpi_sig = *(u32*)t;
                g_diag.acpi_tl = tl;
                g_diag.acpi_off = off;
            }
            for (i = 0; i < tl && i < used - off; ++i) sum += t[i];
            g_diag.acpi_sum = sum & 0xFFu;
            if (tl >= 36 && tl <= used - off) {
                g_diag.acpi_flags |= 2u;
                /* The decisive test is the *identity*: the reply copy still
                 * carries the OEM ids the host read from the physical table.
                 * A checksum precondition is dropped deliberately - cached
                 * copies are not guaranteed to carry a valid one, and that
                 * made the rewrite silently skip every table. */
                if (eq(t + 0x0A, w->old + 0x0A, 6) &&
                    eq(t + 0x10, w->old + 0x10, 8)) {
                    g_diag.acpi_flags |= 4u;
                    copy(t + 0x0A, w->hdr + 0x0A, 6);
                    copy(t + 0x10, w->hdr + 0x10, 8);
                    t[9] = 0;
                    for (i = 0; i < tl; ++i) s += t[i];
                    t[9] = (u8)(0u - (s & 0xFFu));
                    g_diag.acpi_flags |= 8u;
                    ++n;
                    off += tl;
                    continue;
                }
            }
        }
        off += 4;
    }
    return n;
}

static u32 acpi_scrub(u8* buf, u32 used) {
    return acpi_scrub_impl(buf, used, 1);
}

static ntstatus acpi_hook_fn(u32 prov, u32 id, void* buf, u32 len, u32* ret) {
    ACPI_TABLE_FN orig = (ACPI_TABLE_FN)g_acpi_hook.tramp;
    ntstatus st;
    u32 used;
    if (!orig) { g_diag.acpi_flags |= 0x100u; return STATUS_UNSUCCESSFUL; }
    st = orig(prov, id, buf, len, ret);
    ++g_acpi_hook.calls;
    g_diag.acpi_st = (u32)st;
    g_diag.acpi_len = len;
    if (!NT_SUCCESS(st) || !buf) {
        g_diag.acpi_flags |= 0x200u;
        return st;
    }
    used = (ret && *ret) ? *ret : len;
    /* Never scan past the caller's buffer, whatever the length pointer says. */
    if (used > len) used = len;
    if (used > 0x400000u) return st;
    g_acpi_hook.patches += acpi_scrub((u8*)buf, used);
    return st;
}

/* Install an E9 detour at a validated prologue and build a trampoline that
 * carries the displaced bytes.  The hook body is entered with the original
 * stack frame, so arguments pass through unchanged.  Returns 1 on success;
 * *stage names the reason otherwise. */
static int acpi_detour(u64 target, void* hookfn, ACPI_HOOK* h, u32* stage) {
    const PROLOGUE* pro = 0;
    u32 pi, ncand, len;
    long rel;
    long long d;
    u8* tramp;
    u8 patch[8];

    if (h->installed) return 1;
    *stage = ST_ACPI_NOHOOK;
    h->target = target;
    if (!target) return 0;
    ncand = (u32)(sizeof g_prologues / sizeof g_prologues[0]);
    for (pi = 0; pi < ncand; ++pi) {
        if (eq((void*)target, g_prologues[pi].b, g_prologues[pi].len)) {
            pro = &g_prologues[pi];
            break;
        }
    }
    if (!pro) return 0;
    len = pro->len;
    /* The target sits in the paged text section; touch it so the page is
     * resident before the write below maps the real bytes. */
    (void)*(volatile u8*)target;
    d = (long long)((u8*)hookfn) - (long long)((u8*)target + 5);
    if (d < -2147483647LL - 1 || d > 2147483647LL) return 0;
    rel = (long)d;
    tramp = (u8*)ExAllocatePoolWithTag(0, 0x40, 0x41435049u);
    if (!tramp) return 0;
    copy(tramp, pro->b, len);
    tramp[len] = 0xFF;
    tramp[len + 1] = 0x25;
    tramp[len + 2] = tramp[len + 3] = 0;
    tramp[len + 4] = tramp[len + 5] = 0;
    *(u64*)(tramp + len + 6) = target + len;
    patch[0] = 0xE9;
    copy(patch + 1, &rel, 4);
    for (pi = 5; pi < len; ++pi) patch[pi] = 0x90;
    if (!eq((void*)target, pro->b, len)) {
        ExFreePool(tramp);
        return 0;
    }
    if (!text_write(target, patch, len)) {
        ExFreePool(tramp);
        *stage = ST_ACPI_NOWRITE;
        return 0;
    }
    zero(&h->orig, sizeof h->orig);
    zero(&h->patched, sizeof h->patched);
    copy(h->orig, pro->b, len);
    copy(h->patched, patch, len);
    h->len = len;
    h->target = target;
    h->tramp = tramp;
    h->installed = 1;
    *stage = ST_ACPI_OK;
    return 1;
}

static void acpi_detour_remove(ACPI_HOOK* h) {
    if (h->installed && h->len && h->target) {
        if (eq((void*)h->target, h->patched, h->len))
            (void)text_write(h->target, h->orig, h->len);
        if (h->tramp) ExFreePool(h->tramp);
    }
    zero(h, sizeof *h);
}

static int acpi_hook_install(void) {
    u64 target = ntos_export(L"ExGetSystemFirmwareTable");
    g_acpi_hook_stage = ST_ACPI_NOHOOK;
    if (!acpi_detour(target, (void*)acpi_hook_fn, &g_acpi_hook,
                     &g_acpi_hook_stage))
        return 0;
    return 1;
}

/* The user-mode firmware-table API does not go through the export at all:
 * GetSystemFirmwareTable issues NtQuerySystemInformation with class
 * SystemFirmwareTableInformation (0x4C).  Its buffer is a
 * SYSTEM_FIRMWARE_TABLE_INFORMATION with the table in the trailing flexible
 * array, so the table lives at buf+0x10 and the real size lands in the
 * TableBufferLength field at buf+0x0C.  The export detour above only ever saw
 * the probe the driver itself made, which is why C22 still read the originals.
 * The SSDT entry is detoured instead; the returned table is rewritten in the
 * caller's own block, the exact bytes the game is about to parse. */
typedef struct {
    u32 provider;   /* 'ACPI' / 'RSMB' / 'FIRM'                      */
    u32 action;     /* 0 enumerate, 1 get                            */
    u32 table_id;
    u32 length;     /* in: size of the buffer, out: bytes written     */
    u8  data[1];    /* the table itself                               */
} FW_TABLE;
#define FW_TABLE_HDR 0x10u

/* Class 0x4C is dispatched by NtQuerySystemInformation's worker: the four
 * register arguments (class, buffer, length, return-length pointer) are the
 * whole calling convention of the entry the detour replaces, so they are
 * forwarded exactly. */
typedef ntstatus (*QSI_FN)(u32 cls, void* buf, u32 len, u32* ret);

static ntstatus acpi_nt_fn(u32 cls, void* buf, u32 len, u32* ret) {
    QSI_FN orig = (QSI_FN)g_acpi_nt_hook.tramp;
    ntstatus st;
    FW_TABLE* fw = (FW_TABLE*)buf;
    u32 used, n;
    if (!orig) return STATUS_UNSUCCESSFUL;
    st = orig(cls, buf, len, ret);
    if (cls != 0x4Cu || !buf) return st;
    ++g_acpi_nt_hook.calls;
    if (!NT_SUCCESS(st)) return st;
    if (len < FW_TABLE_HDR + 36) return st;
    g_diag.acpi_st = (u32)st;
    g_diag.acpi_len = len;
    /* Preferred path: trust the structured block.  TableBufferLength is the
     * table size on current builds; if a build fills it with the whole system
     * information length, or leaves it at the caller's capacity, the bound
     * below rejects it and the block-wide scan takes over. */
    if ((fw->provider == 0x41435049u || fw->provider == 0x49504341u) &&
        fw->action == 1u) {
        used = fw->length;
        if (used >= 36 && used <= len - FW_TABLE_HDR) {
            n = acpi_scrub_impl(fw->data, used, 0);
            if (n) {
                g_acpi_nt_hook.patches += n;
                return st;
            }
        }
    }
    /* Fallback: scan the caller's whole block from offset 0.  acpi_scrub_impl
     * walks in 4-byte steps, so the table is found wherever it starts, and it
     * only rewrites a signature whose OEM ids still match the originals. */
    if (len > 0x100000u) len = 0x100000u;
    g_acpi_nt_hook.patches += acpi_scrub_impl((u8*)buf, len, 0);
    return st;
}

static int acpi_nt_install(void) {
    u64 target;
    g_acpi_nt_stage = ST_ACPI_NOHOOK;
    /* NtQuerySystemInformation is exported by name (0xA57160 on 26100): the
     * export is the class dispatcher itself, so hooking it catches both the
     * user-mode syscall (SSDT entry 0x36, which points at this same function)
     * and kernel callers.  The previous build resolved it through the runtime
     * SSDT and the lookup returned 0 on this boot, leaving the user-mode path
     * unpatched; the export removes that dependency.  The SSDT is only a
     * fallback for a build that stops exporting the name. */
    target = ntos_export(L"NtQuerySystemInformation");
    if (!target) target = ssdt_lookup(0x36, 0, 0);
    if (!acpi_detour(target, (void*)acpi_nt_fn, &g_acpi_nt_hook,
                     &g_acpi_nt_stage))
        return 0;
    return 1;
}

static void acpi_hook_uninstall(void) {
    acpi_detour_remove(&g_acpi_hook);
    acpi_detour_remove(&g_acpi_nt_hook);
    g_acpi_want_n = 0;
    zero(g_acpi_want, sizeof g_acpi_want);
}

/* ---- disk hook --------------------------------------------------------- */
/* One entry per driver object we hooked.  A machine with several physical
 * disks can put each one behind a different filter driver, so a single slot
 * would leave every disk but Harddisk0 with the real serial.  The dispatch is
 * installed on the driver object; the matching original is recovered from the
 * device object the I/O manager hands to the dispatch. */
#define DISK_MAX_HOOKS 8
typedef struct {
    void* file;     /* reference from IoGetDeviceObjectPointer            */
    void* dev;      /* named disk device (\Device\Harddisk N \DR0)        */
    void* top;      /* top-of-stack reference, when it differs from dev   */
    void* drv;      /* driver object carrying the hook                    */
    void* orig;     /* original IRP_MJ_DEVICE_CONTROL                     */
    void* hook;     /* dispatch we installed into the slot                */
} DISK_HOOK;
static DISK_HOOK g_dhooks[DISK_MAX_HOOKS];
static u32      g_dhook_count;
static void*    g_disk_drv;     /* \Driver\disk, pinned by the hook entry   */
static void*    g_space_drv;    /* \Driver\Spaceport, same treatment        */
static volatile long g_disk_hooked;
/* Set whenever any entry exists in g_dhooks, including the NV control hook.
 * g_disk_hooked alone cannot gate teardown: an apply that enables only the
 * GPU UUID vector installs the NV dispatch and no disk hook, and the dispatch
 * must still be restored before this image unloads. */
static volatile long g_any_hooked;
/* Set only by driver_unload.  A failed text restore at that point would leave
 * an E9 in dxgkrnl pointing at an image that is about to disappear, so the
 * unload path turns it into a controlled bugcheck instead. */
static volatile long g_unloading;
static volatile long g_space_hooked;
static volatile long g_disk_armed;
static u64      g_disk_hits;
static u64      g_disk_calls;   /* every IRP_MJ_DEVICE_CONTROL through the hook */
static u64      g_disk_query;   /* calls whose code is the property query     */
static u64      g_disk_patch;   /* strings actually replaced in a reply       */
static u64      g_disk_ok;      /* queries that returned success              */
static u64      g_disk_pend;    /* queries that returned STATUS_PENDING       */
static u64      g_disk_err;     /* queries that returned an error             */
static u64      g_disk_done;    /* reply rewrites run from the completion      */
/* Spaceport (\Driver\Spaceport) counters.  The Storage Spaces provider in
 * smphost reads the physical-disk identity from this driver's cached SP_DEVICE
 * object, not from the disk device, so the disk hook never sees that query.
 * The same rules are applied to its replies. */
static u64      g_space_calls;
static u64      g_space_sysbuf;
static u64      g_space_nosysbuf;
static u64      g_space_patch;
static u64      g_space_ok;
static u64      g_space_pend;
static u64      g_space_err;
static u64      g_space_plant;
static u64      g_space_done;
/* nvlddmkm control path (\\.\NvAdminDevice).  NVAPI submits its private
 * IOCTLs here; the GPU UUID is one of those replies.  The dispatch runs in
 * the caller's process context and nvlddmkm normally completes the control
 * IRP in its own dispatch, so the reply is patched twice: from the completion
 * routine (covers a forwarded/pending IRP, before the I/O manager copies the
 * system buffer) and directly in the caller's output buffer after a
 * synchronous return (covers a driver that completes without forwarding,
 * where no completion routine in our frame runs). */
static u64      g_nv_calls;
static u64      g_nv_sysbuf;
static u64      g_nv_nosysbuf;
static u64      g_nv_patch;
static u64      g_nv_ok;
static u64      g_nv_pend;
static u64      g_nv_err;
static u64      g_nv_plant;
static u64      g_nv_done;
static u64      g_nv_user;
static volatile long g_nv_armed;
static volatile long g_nv_hooked;
static void*    g_nv_drv;
static GPU_HDR  g_nv_hdr;
static volatile long g_nv_have;
static u16      g_nv_name[24];
static u32      g_nv_nlen;
/* D3DKMTEscape hook.  NVML (nvidia-smi included) obtains the GPU UUID from a
 * Type-0 escape response, not from the \\.\NvAdminDevice IRP path.  The first
 * five bytes of dxgkrnl!NtGdiDdDDIEscape are replaced with an E9 jump to
 * nv_esc_hook, which calls the trampoline built by acpi_detour: the displaced
 * prologue and the rest of the export run as an ordinary nested call, and the
 * private-data buffer is rewritten after the original returns, before the
 * caller resumes.  This is the same detour/trampoline pattern as acpi_hook_fn;
 * the trampoline bytes are position-independent, and the image RVA is resolved
 * at runtime and recorded in the diagnostics. */
typedef struct {
    u32 hAdapter;
    u32 hDevice;
    u32 Type;
    u32 Flags;
    u64 pPrivateDriverData;
    u32 PrivateDriverDataSize;
    u32 hContext;
} ESC_HDR;                        /* D3DKMT_ESCAPE, 0x20 bytes */
ntstatus nv_esc_post(void* esc, ntstatus st);
static ntstatus nv_esc_hook(void* esc);
static ACPI_HOOK g_nv_esc;
static u32      g_nv_esc_stage;
static volatile long g_nv_esc_hooked;
static u64      g_nv_esc_base;
static u32      g_nv_esc_size;
static u32      g_nv_esc_rva;
static u64      g_nv_esc_calls;
static u64      g_nv_esc_ok;
static u64      g_nv_esc_patch;
static u64      g_nv_esc_type0;
static u64      g_nv_esc_skip;
static u32      g_nv_esc_len;
static volatile long g_nv_esc_active;   /* threads inside nv_esc_hook now */
/* Per-IOCTL histogram.  The NVIDIA control codes are private and versioned;
 * the UUID-bearing one is identified at runtime by what its reply contains,
 * never by a hardcoded code. */
#define NVCODE_MAX 24
typedef struct {
    u32 code, calls, outlen, patched;
} NVCODE;
static NVCODE   g_nvcode[NVCODE_MAX];
static u32      g_nvcode_n;
#define NV_SAMPLE_MAX 24
#define NV_SAMPLE_LEN 256
typedef struct {
    u32 code, len, pad[2];
    u8  buf[NV_SAMPLE_LEN];
} NV_SAMPLE;
static NV_SAMPLE g_nvsample[NV_SAMPLE_MAX];
static u32       g_nvsample_n;
static void nvcode_note(u32 code, u32 outlen) {
    u32 i;
    for (i = 0; i < g_nvcode_n; ++i) {
        if (g_nvcode[i].code == code) {
            ++g_nvcode[i].calls;
            if (outlen > g_nvcode[i].outlen) g_nvcode[i].outlen = outlen;
            return;
        }
    }
    if (g_nvcode_n >= NVCODE_MAX) return;
    g_nvcode[g_nvcode_n].code = code;
    g_nvcode[g_nvcode_n].calls = 1;
    g_nvcode[g_nvcode_n].outlen = outlen;
    g_nvcode[g_nvcode_n].patched = 0;
    ++g_nvcode_n;
}
static void nvcode_hit(u32 code, u32 n) {
    u32 i;
    if (!n) return;
    for (i = 0; i < g_nvcode_n; ++i) {
        if (g_nvcode[i].code == code) {
            g_nvcode[i].patched += n;
            return;
        }
    }
}
/* First reply per code, kept for the case where the UUID is present but in an
 * encoding the matcher does not know yet.  The sample is taken before the
 * rewrite, so it shows the original bytes. */
static void nv_capture(u32 code, const u8* buf, u32 len) {
    u32 i;
    if (!buf || !len) return;
    if (len > NV_SAMPLE_LEN) len = NV_SAMPLE_LEN;
    for (i = 0; i < g_nvsample_n; ++i)
        if (g_nvsample[i].code == code) return;
    if (g_nvsample_n >= NV_SAMPLE_MAX) return;
    g_nvsample[g_nvsample_n].code = code;
    g_nvsample[g_nvsample_n].len = len;
    g_nvsample[g_nvsample_n].pad[0] = 0;
    g_nvsample[g_nvsample_n].pad[1] = 0;
    copy(g_nvsample[g_nvsample_n].buf, buf, len);
    ++g_nvsample_n;
}
/* Per-IOCTL-code histogram for the spaceport hook.  The provider's private
 * control codes are not public, so the first eight distinct codes seen are
 * recorded together with the reply size and whether an identity run was
 * replaced in that reply.  That is what distinguishes "the provider never asks
 * spaceport" from "it asks and the bytes are not in the reply". */
#define SPCODE_MAX 8
typedef struct {
    u32 code, calls, outlen, patched;
} SPCODE;
static SPCODE   g_spcode[SPCODE_MAX];
static u32      g_spcode_n;
static void spcode_note(u32 code, u32 outlen) {
    u32 i;
    for (i = 0; i < g_spcode_n; ++i) {
        if (g_spcode[i].code == code) {
            ++g_spcode[i].calls;
            if (outlen > g_spcode[i].outlen) g_spcode[i].outlen = outlen;
            return;
        }
    }
    if (g_spcode_n >= SPCODE_MAX) return;
    g_spcode[g_spcode_n].code = code;
    g_spcode[g_spcode_n].calls = 1;
    g_spcode[g_spcode_n].outlen = outlen;
    g_spcode[g_spcode_n].patched = 0;
    ++g_spcode_n;
}
static void spcode_hit(u32 code, u32 n) {
    u32 i;
    if (!n) return;
    for (i = 0; i < g_spcode_n; ++i)
        if (g_spcode[i].code == code) { g_spcode[i].patched += n; return; }
}
static RULE     g_rules[16];
static RULE     g_ram_rules[16];
static u32      g_rule_count;

/* Per-request completion context.  The completion routine runs after the
 * dispatch, sometimes on another CPU, so it cannot use pointers into the
 * dispatch frame.  A fixed static table avoids a tagged pool allocation (EAC
 * audits BigPool tags) and is bounded, so a stuck IRP can only leak one slot. */
#define DCTX_MAX 64
typedef struct {
    volatile long busy;
    volatile long finished;  /* completion already ran for this IRP       */
    void* irp;
    u8*   frame;        /* the stack location we planted the routine in   */
    void* mdl;
    void* userbuf;
    u8*   umap;         /* kernel alias of the locked caller pages        */
    u32   userlen;
    u32   code;
    u32   kind;
    u32   outlen;
    u32   prop;
    u32   pid;
    /* The frame we replace can already carry a completion routine.  Volume
     * queries forwarded by partmgr are the normal case: partmgr puts its own
     * routine in the disk frame and expects it to run (and may return
     * STATUS_MORE_PROCESSING_REQUIRED).  Dropping it left the volume IRP
     * half-completed and CLASSPNP later freed the same packet twice
     * (bugcheck 0x44 in IoFreeIrp).  Save the old triple and chain it after
     * the reply rewrite, exactly as the I/O manager would have called it. */
    void* prev_done;
    void* prev_ctx;
    u8    prev_ctl;
} DCTX;
static DCTX g_dctx[DCTX_MAX];
static u64  g_disk_direct;
static u64  g_disk_direct_skip;
static u64  g_disk_plant;

long _InterlockedCompareExchange(volatile long* dest, long exch, long comp);
long _InterlockedExchange(volatile long* dest, long value);
long _InterlockedIncrement(volatile long* dest);
long _InterlockedDecrement(volatile long* dest);
#pragma intrinsic(_InterlockedCompareExchange, _InterlockedExchange)
#pragma intrinsic(_InterlockedIncrement, _InterlockedDecrement)

static ntstatus disk_control(void* dev, void* irp);
static ntstatus space_control(void* dev, void* irp);
static ntstatus nv_control(void* dev, void* irp);
static ntstatus disk_done(void* dev, void* irp, void* ctx);
static u32      nv_patch_buf(u8* buf, u32 win);
static void     nv_capture(u32 code, const u8* buf, u32 len);
static void     gpu_le16(const u8 in[16], u8 out[16]);
static int      install_nv_hook(void);
static void     patch_buf(u8* buf, u32 win, int from_space);
static void     unhook_disk(void);

static DCTX* dctx_alloc(void) {
    u32 i;
    for (i = 0; i < DCTX_MAX; ++i) {
        if (_InterlockedCompareExchange(&g_dctx[i].busy, 1, 0) == 0) {
            DCTX* c = &g_dctx[i];
            c->irp = 0; c->frame = 0; c->mdl = 0; c->userbuf = 0; c->umap = 0;
            c->userlen = 0;
            c->code = 0; c->kind = 0; c->outlen = 0; c->prop = 0;
            c->pid = 0;
            c->prev_done = 0; c->prev_ctx = 0;
            c->prev_ctl = 0;
            c->finished = 0;
            return c;
        }
    }
    return 0;
}
/* The same IRP is dispatched by every device in the attachment chain that
 * shares the hooked driver object, so the first pass allocates the context and
 * plants one completion routine; later passes reuse it.  Keying on the IRP is
 * what makes this independent of the CurrentLocation/StackCount arithmetic,
 * which only matched the true top frame for a minority of the requests. */
static DCTX* dctx_find(void* irp) {
    u32 i;
    if (!irp) return 0;
    for (i = 0; i < DCTX_MAX; ++i)
        if (g_dctx[i].busy && g_dctx[i].irp == irp) return &g_dctx[i];
    return 0;
}
static void dctx_free(DCTX* c) {
    if (!c) return;
    c->irp = 0; c->frame = 0; c->mdl = 0; c->userbuf = 0; c->umap = 0;
    c->userlen = 0;
    _InterlockedExchange(&c->busy, 0);
}
/* Release a context that never made it into an IRP frame.  The DIRECT setup
 * may already have locked and aliased the caller's pages, so those must be
 * torn down before the slot is returned. */
static void dctx_discard(DCTX* c) {
    if (!c) return;
    if (c->umap) {
        MmUnmapLockedPages(c->umap, c->mdl);
        c->umap = 0;
    }
    if (c->mdl) {
        MmUnlockPages(c->mdl);
        IoFreeMdl(c->mdl);
        c->mdl = 0;
    }
    dctx_free(c);
}
/* Install the reply completion in the frame the dispatch received.  That frame
 * can already carry a completion routine: volume queries forwarded by partmgr
 * have partmgr's routine there, and the disk class driver can be called from
 * below another filter.  The old triple is saved and chained by disk_done;
 * overwriting it left the volume request half-completed and CLASSPNP later
 * freed the packet twice (bugcheck 0x44 in IoFreeIrp).
 *
 * Returns 0 when the frame already carries our routine but no matching
 * context, which means a previous context was released; nothing is planted in
 * that case. */
static int dctx_install(DCTX* c, u8* cur) {
    void* prev = *(void**)(cur + IOS_COMPL);
    if (prev == (void*)disk_done) return 0;
    c->frame     = cur;
    c->prev_done = prev;
    c->prev_ctx  = *(void**)(cur + IOS_COMPCTX);
    c->prev_ctl  = *(u8*)(cur + IOS_CONTROL);
    *(void**)(cur + IOS_COMPL) = (void*)disk_done;
    *(void**)(cur + IOS_COMPCTX) = (void*)c;
    /* Keep SL_PENDING_RETURNED (bit 0) for the driver below; force all three
     * invoke cases so our context is always released.  The saved routine is
     * called only on the completions its own control byte selected. */
    *(u8*)(cur + IOS_CONTROL) = (u8)(0xE0 | (c->prev_ctl & 0x01));
    return 1;
}
static u32 disk_kind(u32 code) {
    if (code == IOCTL_STORAGE_QUERY_PROPERTY) return DK_PROP;
    if (code == IOCTL_STORAGE_PROTOCOL_COMMAND ||
        code == IOCTL_STORAGE_PROTOCOL_COMMAND_ALT) return DK_PROTO;
    if (code == IOCTL_SCSI_PASS_THROUGH) return DK_SCSI;
    if (code == IOCTL_SCSI_PASS_THROUGH_DIRECT ||
        code == IOCTL_SCSI_PASS_THROUGH_DIRECT_ALT) return DK_SCSI_DIR;
    if (code == IOCTL_ATA_PASS_THROUGH ||
        code == IOCTL_ATA_PASS_THROUGH_ALT) return DK_ATA;
    if (code == IOCTL_ATA_PASS_THROUGH_DIRECT ||
        code == IOCTL_ATA_PASS_THROUGH_DIRECT_ALT) return DK_ATA_DIR;
    if (code == IOCTL_SMART_RCV_DRIVE_DATA) return DK_SMART;
    return 0;
}

/* Original dispatch for the driver object that owns dev.  The hook is only
 * installed on driver objects recorded here, so a miss means the packet came
 * from a driver we never touched and must not be rewritten. */
static void* disk_orig_for(void* dev) {
    void* drv;
    u32 i;
    if (!dev) return 0;
    drv = *(void**)((u8*)dev + DEV_DRVOBJ);
    for (i = 0; i < g_dhook_count; ++i)
        if (g_dhooks[i].drv == drv) return g_dhooks[i].orig;
    return 0;
}

/* The reply is rewritten at the disk FDO frame, so the decision is made on the
 * dispatch target (`dev`), never on the caller's handle.  A volume handle
 * (\\.\C:) names the volume device in FileObject->DeviceObject, but partmgr
 * forwards the property query down to the disk FDO, and Storage WMI reads the
 * disk identity exactly that way: gating on the FileObject rejected every WMI
 * query while the raw-disk path kept working.  `dev` cannot be a foreign
 * device: this dispatch is installed on \Driver\disk's own driver object,
 * which serves only disk devnodes. */

/* Device objects recorded for the originator gate.  Each entry is the object
 * that \\.\PhysicalDriveN resolves to, obtained from the same path user mode
 * opens (\??\PhysicalDriveN), so the pointer is the one a device handle
 * carries.  The record also keeps the device's driver name and Vpb/DeviceType
 * so `dump` shows what the gate is actually comparing when it rejects. */
#define DISK_PDO_MAX 8
typedef struct {
    void* dev;
    void* drv;
    u32   vpb;
    u32   dt;
    u32   nlen;
    u32   pad;
    u16   name[24];
} PDO_REC;
static PDO_REC g_pdo[DISK_PDO_MAX];
static u32     g_pdo_count;

static void copy_drv_name(void* drv, u16* out, u32 cap, u32* outlen) {
    u32 len = 0, i = 0;
    u16* buf = 0;
    if (cap) out[0] = 0;
    if (outlen) *outlen = 0;
    if (!drv) return;
    len = *(u16*)((u8*)drv + DRV_NAME);
    buf = *(u16**)((u8*)drv + DRV_NAME + 8);
    if (!buf || len < 2 || len > cap - 2) return;
    for (i = 0; i < len / 2; ++i) out[i] = buf[i];
    out[i] = 0;
    if (outlen) *outlen = i * 2;
}

static void disk_pdo_add(void* dev) {
    PDO_REC* r;
    u32 i;
    if (!dev) return;
    for (i = 0; i < g_pdo_count; ++i)
        if (g_pdo[i].dev == dev) return;
    if (g_pdo_count >= DISK_PDO_MAX) return;
    r = &g_pdo[g_pdo_count++];
    r->dev = dev;
    r->drv = *(void**)((u8*)dev + DEV_DRVOBJ);
    r->vpb = *(void**)((u8*)dev + DEV_VPB) ? 1u : 0u;
    r->dt  = *(u32*)((u8*)dev + DEV_TYPE);
    r->pad = 0;
    copy_drv_name(r->drv, r->name, sizeof r->name, &r->nlen);
}

/* Rejected-query ring, drained through `dump`.  Only the first few misses are
 * kept: they name the device and file object the gate saw, which is the only
 * way to tell "wrong device recorded" from "wrong offset read". */
#define GATE_MAX 6
typedef struct {
    void* odev;
    void* odrv;
    void* dev;
    void* ddrv;
    void* fobj;
    u32   vpb;
    u32   dt;
    u32   fname_len;
    u32   hit;
    u16   fname[48];
} GATE_REC;
static GATE_REC g_gate[GATE_MAX];
static u32      g_gate_n;
static u32      g_gate_ok;
static u32      g_gate_bad;

static void gate_record(void* odev, void* fobj, void* dev) {
    GATE_REC* r;
    u16* fname;
    u32 len, i;
    if (g_gate_n >= GATE_MAX) return;
    r = &g_gate[g_gate_n++];
    r->odev = odev;
    r->odrv = odev ? *(void**)((u8*)odev + DEV_DRVOBJ) : 0;
    r->dev  = dev;
    r->ddrv = dev ? *(void**)((u8*)dev + DEV_DRVOBJ) : 0;
    r->fobj = fobj;
    r->vpb  = (odev && *(void**)((u8*)odev + DEV_VPB)) ? 1u : 0u;
    r->dt   = odev ? *(u32*)((u8*)odev + DEV_TYPE) : 0;
    len = 0;
    fname = 0;
    if (fobj) {
        len = *(u16*)((u8*)fobj + FO_FNAME);
        fname = *(u16**)((u8*)fobj + FO_FNAME + 8);
        if (len > 0x200 || !fname) len = 0;
    }
    r->fname_len = len;
    for (i = 0; i < 48; ++i) r->fname[i] = 0;
    if (len) {
        u32 w = len / 2;
        if (w > 48) w = 48;
        for (i = 0; i < w; ++i) r->fname[i] = fname[i];
    }
}

/* Originator gate.  `dev` is the device object the IRP was dispatched to; the
 * hook lives on \Driver\disk's driver object, so a match means this is a disk
 * devnode and nothing else.  That covers both shapes of the same request:
 *   - raw disk:  \\.\PhysicalDriveN        (FileObject->DeviceObject is the
 *                                           disk device, in g_pdo);
 *   - volume:    \\.\C:                    (FileObject->DeviceObject is the
 *                                           volume, but partmgr forwards the
 *                                           query to the disk FDO).
 * The old FileObject whitelist covered only the first, which is why the
 * storage WMI provider kept reporting the real model and serial. */
static int disk_target_ok(void* dev, void* odev, void* fobj) {
    void* drv = dev ? *(void**)((u8*)dev + DEV_DRVOBJ) : 0;
    if (g_disk_drv && drv == g_disk_drv) { ++g_gate_ok; return 1; }
    ++g_gate_bad;
    gate_record(odev, fobj, dev);
    return 0;
}

/* First query reply captured after arming, copied into the shared channel on
 * OP_STAT for the host-side 'dump' action.  Called from the completion routine
 * before the rewrite, so the blob shows what the storage stack actually
 * returned (old serial included).  It is recorded unconditionally: a null
 * buffer or a short window is exactly the information needed when the rewrite
 * does not fire. */
static u8  g_dump[4096];
static u32 g_dump_n;
static u32 g_dump_sticky;

static void capture_dump(const u8* src, u32 hint, u32 prop, ntstatus st) {
    u32 n = 0, win = 0, i;
    if (g_dump_sticky) return;
    *(u32*)(g_dump + 0)  = 0x504D4444u;    /* 'DDMP' */
    *(u32*)(g_dump + 4)  = (u32)st;
    *(u32*)(g_dump + 8)  = hint;
    *(u32*)(g_dump + 12) = hint;           /* returned length is not readable
                                            * after completion; use the window */
    *(u32*)(g_dump + 16) = prop;                         /* request property */
    *(u32*)(g_dump + 20) = 0;              /* system buffer already released */
    *(u32*)(g_dump + 24) = (u32)(u64)src;
    if (src) {
        win = hint;
        if (win > 0x10000u) win = 0x10000u;
    }
    if (src && win >= 36) {
        *(u32*)(g_dump + 28) = *(u32*)(src + 4);     /* descriptor Size   */
        *(u32*)(g_dump + 32) = *(u32*)(src + 12);    /* VendorIdOffset    */
        *(u32*)(g_dump + 36) = *(u32*)(src + 16);    /* ProductIdOffset   */
        *(u32*)(g_dump + 40) = *(u32*)(src + 20);    /* RevisionOffset    */
        *(u32*)(g_dump + 44) = *(u32*)(src + 24);    /* SerialNumberOff   */
        n = win < 128 ? win : 128;
        for (i = 0; i < n; ++i) g_dump[64 + i] = src[i];
    }
    *(u32*)(g_dump + 48) = g_rule_count;
    *(u32*)(g_dump + 52) = n;
    *(u32*)(g_dump + 56) = (u32)g_disk_armed;
    *(u32*)(g_dump + 60) = (u32)g_disk_pend;
    g_dump_n = 64 + n;
    /* Prefer StorageDeviceProperty (prop 0); other property ids may overwrite
     * the blob until one of those arrives. */
    if (prop == 0) g_dump_sticky = 1;
}

/* Gate diagnostics appended to the dump blob at 1024: the recorded device
 * objects and the first rejected queries.  `dump` prints the whole blob, so a
 * rejection names the device, its driver and the handle's FileName without a
 * debugger. */
/* NV control-hook diagnostics.  Published in two places: a compact copy in
 * the disk dump blob (visible with `dump`), and a full copy, samples included,
 * in a separate DATA slot that `stat`/`nvdump` read. */
#define GDUMP_NV_OFF 3200
#define NV_DIAG_HDR  112
#define NV_DIAG_NAME 48
#define NV_DIAG_LEN  (NV_DIAG_HDR + NV_DIAG_NAME + NVCODE_MAX * 16)
static void nv_diag_fill(u32* s) {
    s[0]  = 0x5453564Eu;                 /* 'NVST' */
    s[1]  = (u32)g_nv_hooked;
    s[2]  = (u32)g_nv_armed;
    s[3]  = (u32)g_nv_calls;
    s[4]  = (u32)g_nv_sysbuf;
    s[5]  = (u32)g_nv_nosysbuf;
    s[6]  = (u32)g_nv_patch;
    s[7]  = (u32)g_nv_ok;
    s[8]  = (u32)g_nv_err;
    s[9]  = (u32)g_nv_plant;
    s[10] = (u32)g_nv_pend;
    s[11] = (u32)g_nv_done;
    s[12] = (u32)g_nv_user;
    s[13] = g_nvcode_n;
    s[14] = g_nvsample_n;
    s[15] = g_nv_nlen;
    /* D3DKMTEscape hook.  The image base/size/RVA prove which loaded dxgkrnl
     * export the E9 was written to; the counters separate "called" from
     * "Type 0 response seen" and "bytes actually rewritten". */
    s[16] = (u32)g_nv_esc_hooked;
    s[17] = (u32)g_nv_esc_calls;
    s[18] = (u32)g_nv_esc_patch;
    s[19] = (u32)g_nv_esc_ok;
    s[20] = (u32)g_nv_esc_type0;
    s[21] = (u32)g_nv_esc_skip;
    s[22] = g_nv_esc_stage;
    s[23] = g_nv_esc_rva;
    *(u64*)(s + 24) = g_nv_esc_base;
    s[26] = g_nv_esc_size;
    s[27] = g_nv_esc_len;
}
static void nv_diag_copy(u8* dst) {
    u32 i;
    nv_diag_fill((u32*)dst);
    copy(dst + NV_DIAG_HDR, g_nv_name, sizeof g_nv_name);
    for (i = 0; i < NVCODE_MAX; ++i) {
        u8* c = dst + NV_DIAG_HDR + NV_DIAG_NAME + i * 16u;
        if (i < g_nvcode_n) {
            *(u32*)(c + 0)  = g_nvcode[i].code;
            *(u32*)(c + 4)  = g_nvcode[i].calls;
            *(u32*)(c + 8)  = g_nvcode[i].outlen;
            *(u32*)(c + 12) = g_nvcode[i].patched;
        } else {
            zero(c, 16);
        }
    }
}
/* Full copy for OP_STAT: length word, then the same header/codes followed by
 * every captured reply.  This is how an unknown UUID encoding is identified
 * without a debugger: the sample is the pre-rewrite reply. */
static u32 nv_stat_copy(u8* dst, u32 cap) {
    u32 i, off;
    u8* p;
    if (!dst || cap < 8) return 0;
    p = dst + 4;
    cap -= 4;
    off = NV_DIAG_LEN;
    for (i = 0; i < g_nvsample_n && i < NV_SAMPLE_MAX; ++i) {
        u32 need = 16u + NV_SAMPLE_LEN;
        if (off + need > cap) break;
        zero(p + off, need);
        *(u32*)(p + off + 0) = g_nvsample[i].code;
        *(u32*)(p + off + 4) = g_nvsample[i].len;
        copy(p + off + 16, g_nvsample[i].buf, NV_SAMPLE_LEN);
        off += need;
    }
    nv_diag_copy(p);
    *(u32*)dst = off;
    return off;
}

#define GDUMP_DIAG_OFF 1024
/* Spaceport hook counters live in a fixed slot near the end of the 4 KiB dump
 * blob (the variable gate/PDO area above stays well below it), so a `stat`
 * can decode them without changing the REP layout. */
#define GDUMP_SPACE_OFF 3008
static u32 dump_diag(void) {
    u8* b = g_dump + GDUMP_DIAG_OFF;
    u32 i, off;
    *(u32*)(b + 0)  = 0x45544147u;        /* 'GATE' */
    *(u32*)(b + 4)  = g_pdo_count;
    *(u32*)(b + 8)  = g_gate_ok;
    *(u32*)(b + 12) = g_gate_bad;
    *(u32*)(b + 16) = g_dhook_count;
    *(u32*)(b + 20) = g_gate_n;
    *(u32*)(b + 24) = (u32)g_disk_armed;
    *(u32*)(b + 28) = g_rule_count;
    off = 32;
    for (i = 0; i < g_pdo_count && i < DISK_PDO_MAX; ++i) {
        copy(b + off, &g_pdo[i], sizeof g_pdo[i]);
        off += sizeof g_pdo[i];
    }
    for (i = 0; i < g_gate_n && i < GATE_MAX; ++i) {
        copy(b + off, &g_gate[i], sizeof g_gate[i]);
        off += sizeof g_gate[i];
    }
    for (i = 0; i < g_dhook_count && i < DISK_MAX_HOOKS; ++i) {
        u16 name[24];
        u32 nlen = 0;
        copy_drv_name(g_dhooks[i].drv, name, sizeof name, &nlen);
        *(u64*)(b + off) = (u64)g_dhooks[i].drv;
        *(u32*)(b + off + 8) = nlen;
        *(u32*)(b + off + 12) = 0;
        copy(b + off + 16, name, sizeof name);
        off += 16 + sizeof name;
    }
    {
        u8* s = g_dump + GDUMP_SPACE_OFF;
        *(u32*)(s + 0)  = (u32)g_space_hooked;
        *(u32*)(s + 4)  = (u32)g_space_calls;
        *(u32*)(s + 8)  = (u32)g_space_sysbuf;
        *(u32*)(s + 12) = (u32)g_space_nosysbuf;
        *(u32*)(s + 16) = (u32)g_space_patch;
        *(u32*)(s + 20) = (u32)g_space_ok;
        *(u32*)(s + 24) = (u32)g_space_err;
        *(u32*)(s + 28) = (u32)g_space_plant;
        *(u32*)(s + 32) = (u32)g_space_pend;
        *(u32*)(s + 36) = (u32)g_space_done;
        {
            u8* c = g_dump + GDUMP_SPACE_OFF + 40;
            u32 k;
            for (k = 0; k < SPCODE_MAX; ++k, c += 16) {
                u32 idx = k < g_spcode_n ? k : SPCODE_MAX;
                if (k < g_spcode_n && k < SPCODE_MAX) {
                    *(u32*)(c + 0) = g_spcode[idx].code;
                    *(u32*)(c + 4) = g_spcode[idx].calls;
                    *(u32*)(c + 8) = g_spcode[idx].outlen;
                    *(u32*)(c + 12) = g_spcode[idx].patched;
                } else {
                    *(u32*)(c + 0) = 0;
                    *(u32*)(c + 4) = 0;
                    *(u32*)(c + 8) = 0;
                    *(u32*)(c + 12) = 0;
                }
            }
        }
        if (off < GDUMP_SPACE_OFF + 40u + SPCODE_MAX * 16u - GDUMP_DIAG_OFF)
            off = GDUMP_SPACE_OFF + 40u + SPCODE_MAX * 16u - GDUMP_DIAG_OFF;
    }
    {
        u8* s = g_dump + GDUMP_NV_OFF;
        nv_diag_copy(s);
        if (off < GDUMP_NV_OFF + NV_DIAG_LEN - GDUMP_DIAG_OFF)
            off = GDUMP_NV_OFF + NV_DIAG_LEN - GDUMP_DIAG_OFF;
    }
    return GDUMP_DIAG_OFF + off;
}

/* Hook one driver object's device-control slot and pin its object.  The same
 * driver object is shared by every disk, so the second disk normally reuses
 * the entry.  Pinning the driver object (not the device) keeps the slot valid
 * without blocking PnP removal of a disk.  `hookfn` names the dispatch to
 * install, so the disk and spaceport hooks share one table and one restore
 * path without confusing each other's slot. */
static int hook_driver_obj(void* drv, void* pin, void* hookfn) {
    void** slots;
    u32 i;
    if (!drv || !hookfn) return 0;
    for (i = 0; i < g_dhook_count; ++i)
        if (g_dhooks[i].drv == drv) return 1;
    slots = (void**)((u8*)drv + DRV_MAJOR);
    if (slots[IRP_MJ_DEVICE_CONTROL] == hookfn) return 1;
    if (!slots[IRP_MJ_DEVICE_CONTROL] || g_dhook_count >= DISK_MAX_HOOKS)
        return 0;
    g_dhooks[g_dhook_count].file = 0;
    g_dhooks[g_dhook_count].dev = pin;
    g_dhooks[g_dhook_count].top = 0;
    g_dhooks[g_dhook_count].drv = drv;
    g_dhooks[g_dhook_count].orig = slots[IRP_MJ_DEVICE_CONTROL];
    g_dhooks[g_dhook_count].hook = hookfn;
    if (pin) {
        ObfReferenceObject(pin);
        g_dhooks[g_dhook_count].top = pin;
    }
    ++g_dhook_count;
    g_any_hooked = 1;
    slots[IRP_MJ_DEVICE_CONTROL] = hookfn;
    return 1;
}

/* Resolve a driver object by its \Driver\Name.  The hook is installed on the
 * two driver objects that dispatch the disk devnode (the class driver and the
 * partition filter) instead of walking device stacks: the walk reached
 * storport/pci.sys, whose single driver object serves every PCI device on the
 * machine, and a storage re-enumeration then routed unrelated IRPs through the
 * hook (0xEF, CRITICAL_PROCESS_DIED).  Looking the objects up by name keeps the
 * hook off every other driver, whatever the stack looks like. */
static void* drv_lookup(const wchar* name) {
    USTR us;
    void* obj = 0;
    u32 n = 0;
    while (name[n]) ++n;
    us.Length = (u16)(n * 2);
    us.MaximumLength = us.Length;
    us.Buffer = (wchar*)name;
    if (!NT_SUCCESS(ObReferenceObjectByName(&us, 0x40, 0, 0,
                                            IoDriverObjectType, 0, 0, &obj)))
        return 0;
    return obj;
}

/* Record every \??\PhysicalDriveN device object and hook the two disk driver
 * objects once.  The open path is the one user mode uses, so the recorded
 * device pointer is exactly what a raw-disk handle carries in
 * FileObject->DeviceObject.  \Device\Harddisk N \DRk is not used: the namespace
 * suffix is not always DR0 (an NVMe namespace here is DR1). */
static int install_disk_hook(void) {
    u32 i, ok = 0;
    if (g_disk_hooked) return 1;
    for (i = 0; i < 16; ++i) {
        wchar name[64];
        USTR us;
        void* file = 0;
        void* dev = 0;
        u32 p = 0;
        char num[4];
        int n = 0;
        u32 s = i;
        put_ascii(name, &p, "\\??\\PhysicalDrive");
        do { num[n++] = (char)('0' + (s % 10)); s /= 10; } while (s);
        while (n) name[p++] = (wchar)num[--n];
        name[p] = 0;
        us.Length = (u16)(wlen(name) * 2);
        us.MaximumLength = us.Length;
        us.Buffer = name;
        if (!NT_SUCCESS(IoGetDeviceObjectPointer(&us, 0x80, &file, &dev)) || !dev) {
            if (file) ObfDereferenceObject(file);
            continue;
        }
        disk_pdo_add(*(void**)((u8*)file + FO_DEVOBJ));
        ObfDereferenceObject(file);
    }
    {
        void* d = drv_lookup(L"\\Driver\\Disk");
        if (d) {
            if (hook_driver_obj(d, d, (void*)disk_control)) { ok = 1; g_disk_drv = d; }
            ObfDereferenceObject(d);
        }
    }
    /* The Storage Spaces provider (smphost) reads MSFT_PhysicalDisk identity
     * from \Device\Spaceport, which keeps its own copy of the physical-disk
     * identity captured at boot.  A disk-level hook cannot change that copy,
     * and spaceport is a boot/STOPPABLE driver that cannot be restarted at
     * runtime (ControlService 1052, pnputil 50/3010, Discover levels 0-3 do
     * not refresh it).  Patching its replies is therefore the only way to make
     * Get-PhysicalDisk agree with Get-Disk.  The hook installs on the driver
     * object, so every spaceport device is covered. */
    {
        void* s = drv_lookup(L"\\Driver\\Spaceport");
        if (s) {
            if (hook_driver_obj(s, s, (void*)space_control)) {
                g_space_drv = s;
                g_space_hooked = 1;
            }
            ObfDereferenceObject(s);
        }
    }
    /* \Driver\partmgr is deliberately not hooked.  It dispatches above the
     * disk FDO, so planting there would put the completion routine in the
     * volume/partition frames, which is the arrangement that deadlocked the
     * volume stack and produced bugcheck 0x44.  Every identity query that
     * matters is forwarded down to the disk FDO, where the disk hook sees it. */
    if (!ok) return 0;
    g_disk_hooked = 1;
    return 1;
}

/* Hook the driver that serves \\.\NvAdminDevice (NVAPI's control device).
 * The device path is what nvapi64_impl opens with CreateFileW and drives with
 * DeviceIoControl, so its driver object is the one whose dispatch sees every
 * NVIDIA private IOCTL, nvidia-smi's UUID query included.  Resolving the
 * device first is deliberate: if a filter sits above nvlddmkm, hooking the
 * filter still sees the user's request while hooking nvlddmkm could miss a
 * reply that never travels down.  \Driver\nvlddmkm is the fallback. */
static int install_nv_hook(void) {
    static const wchar link[] = L"\\??\\NvAdminDevice";
    USTR us;
    void* file = 0;
    void* dev = 0;
    void* drv = 0;
    u32 n = 0;
    if (g_nv_hooked) return 1;
    while (link[n]) ++n;
    us.Length = (u16)(n * 2);
    us.MaximumLength = us.Length;
    us.Buffer = (wchar*)link;
    if (NT_SUCCESS(IoGetDeviceObjectPointer(&us, 0, &file, &dev)) && dev) {
        drv = *(void**)((u8*)dev + DEV_DRVOBJ);
        if (drv) ObfReferenceObject(drv);
        ObfDereferenceObject(file);
    }
    if (!drv) drv = drv_lookup(L"\\Driver\\nvlddmkm");
    if (!drv) return 0;
    copy_drv_name(drv, g_nv_name, sizeof g_nv_name, &g_nv_nlen);
    if (!hook_driver_obj(drv, drv, (void*)nv_control)) {
        ObfDereferenceObject(drv);
        return 0;
    }
    g_nv_drv = drv;
    /* hook_driver_obj keeps its own reference in g_dhooks, so drop the
     * lookup/reference taken above. */
    ObfDereferenceObject(drv);
    g_nv_hooked = 1;
    return 1;
}

/* The context is keyed on the IRP: the first pass allocates it and plants the
 * completion routine, later passes reuse it and plant nothing.  That is
 * independent of CurrentLocation/StackCount (which only matched the true top
 * frame for a minority of requests) and it avoids stacking the same routine
 * in several frames, the arrangement that once produced bugcheck 0x44.
 *
 * The planted frame sees both reply shapes:
 *   - synchronous: the routine runs during IoCompleteRequest, before the I/O
 *     manager copies the system buffer into the caller's buffer;
 *   - asynchronous: the dispatch returns STATUS_PENDING and the routine runs
 *     when the packet finally completes.
 * The routine never touches IRP ownership, it only rewrites the reply.  The
 * DIRECT variants are patched through a kernel alias created while the
 * dispatch still runs in the caller's context. */
static ntstatus disk_control(void* dev, void* irp) {
    u8* cur = *(u8**)((u8*)irp + IRP_CURSTK);
    void* orig = disk_orig_for(dev);
    u32 code = 0, kind = 0;
    int target = 0;
    ntstatus st;
    DCTX* c = 0;
    if (!orig) return STATUS_UNSUCCESSFUL;
    ++g_disk_calls;
    if (cur && g_disk_armed == 1) {
        code = *(u32*)(cur + IOS_PARAMS + IOS_CTLCODE);
        kind = disk_kind(code);
        if (kind) {
            void* fobj = *(void**)(cur + IOS_FILEOBJ);
            void* odev = fobj ? *(void**)((u8*)fobj + FO_DEVOBJ) : 0;
            ++g_disk_query;
            target = disk_target_ok(dev, odev, fobj);
        }
    }
    if (target) {
        c = dctx_find(irp);
        if (!c) {
            c = dctx_alloc();
            if (c) {
                u8* sb = *(u8**)((u8*)irp + IRP_SYSBUF);
                c->irp = irp;
                c->code = code;
                c->kind = kind;
                c->prop = 0xFFFFFFFFu;
                c->outlen = *(u32*)(cur + IOS_PARAMS + IOS_OUTLEN);
                c->pid = (u32)(u64)PsGetCurrentProcessId();
                if (kind == DK_PROP && sb) {
                    u32 inlen = *(u32*)(cur + IOS_PARAMS + IOS_INLEN);
                    if (inlen >= 4) c->prop = *(u32*)sb; /* STORAGE_PROPERTY_ID */
                }
                /* The DIRECT variants carry the reply in the caller's buffer,
                 * not the system buffer.  Lock those pages and keep a kernel
                 * alias now, at PASSIVE_LEVEL in the caller's context: the
                 * completion routine may run on another CPU at DISPATCH_LEVEL,
                 * where a fresh mapping is not guaranteed to succeed.  The
                 * alias stays valid until the routine unmaps it, and writing
                 * through it cannot touch another process's address space. */
                if ((kind == DK_SCSI_DIR || kind == DK_ATA_DIR) && sb &&
                    KeGetCurrentIrql() == 0) {
                    void* ub = *(void**)(sb + 24);
                    u32 ul = (kind == DK_SCSI_DIR) ? *(u32*)(sb + 12)
                                                   : *(u32*)(sb + 8);
                    int data_in = (kind == DK_SCSI_DIR) ? (sb[8] != 0)
                                                        : ((*(u16*)(sb + 2) & 0x02) != 0);
                    int pages_ok = 1;
                    u32 k;
                    if (data_in && ub && (u64)ub < 0x0000800000000000ull &&
                        ul && ul <= 0x10000u) {
                        for (k = 0; k < ul; k += 0x1000u) {
                            if (!MmIsAddressValid((u8*)ub + k)) {
                                pages_ok = 0;
                                break;
                            }
                        }
                    } else {
                        pages_ok = 0;
                    }
                    if (pages_ok) {
                        void* mdl = IoAllocateMdl(ub, ul, 0, 0, 0);
                        if (mdl) {
                            u8* alias;
                            MmProbeAndLockPages(mdl, 1 /* UserMode */,
                                                2 /* IoModifyAccess */);
                            alias = (u8*)MmMapLockedPagesSpecifyCache(
                                mdl, 0 /* KernelMode */, 1 /* MmCached */,
                                0, 0, 0x10);
                            if (alias) {
                                c->mdl = mdl;
                                c->userbuf = ub;
                                c->umap = alias;
                                c->userlen = ul;
                                ++g_disk_direct;
                            } else {
                                MmUnlockPages(mdl);
                                IoFreeMdl(mdl);
                                ++g_disk_direct_skip;
                            }
                        }
                    } else {
                        ++g_disk_direct_skip;
                    }
                }
                /* Save and chain a completion routine that was already in
                 * this frame: partmgr installs one on volume-forwarded
                 * queries and can return STATUS_MORE_PROCESSING_REQUIRED
                 * from it.  Dropping that routine double-freed the IRP. */
                if (dctx_install(c, cur)) {
                    ++g_disk_plant;
                } else {
                    dctx_discard(c);
                    c = 0;
                }
            }
        }
    }
    st = ((ntstatus(*)(void*, void*))orig)(dev, irp);
    if (!target || !c) return st;
    if (st == (ntstatus)0x103 /* STATUS_PENDING */) {
        /* The completion routine owns the reply now.  Do not touch any IRP
         * field: on another CPU it may already be completing. */
        ++g_disk_pend;
        return st;
    }
    if (NT_SUCCESS(st) || st == (ntstatus)0x80000005) ++g_disk_ok;
    else ++g_disk_err;
    /* The completion routine rewrote the reply before this return.  Do not
     * touch the system buffer here: IoCompleteRequest may already have freed
     * it.  The DIRECT user buffer was rewritten from the same completion. */
    return st;
}

/* Spaceport device control.  Same completion-context scheme as the disk hook:
 * the reply is rewritten inside IoCompleteRequest, before the caller sees it.
 *
 * Only replies are touched.  spaceport accepts its own private IOCTL set, so
 * the code cannot be classified like IOCTL_STORAGE_QUERY_PROPERTY; instead the
 * rule runs are exact same-length identity bytes, and a reply that carries no
 * identity run is left byte-identical.  Both narrow and UTF-16LE forms are
 * rewritten (see patch_buf), because the SP_DEVICE cache and the provider
 * structures use UNICODE_STRING for serial/model/firmware. */
static ntstatus space_control(void* dev, void* irp) {
    u8* cur = *(u8**)((u8*)irp + IRP_CURSTK);
    void* orig = disk_orig_for(dev);
    ntstatus st;
    DCTX* c = 0;
    if (!orig) return STATUS_UNSUCCESSFUL;
    ++g_space_calls;
    if (cur && g_disk_armed == 1 && g_space_hooked) {
        c = dctx_find(irp);
        if (!c) {
            c = dctx_alloc();
            if (c) {
                u8* sb = *(u8**)((u8*)irp + IRP_SYSBUF);
                u32 code = *(u32*)(cur + IOS_PARAMS + IOS_CTLCODE);
                c->irp = irp;
                c->code = code;
                c->kind = DK_SPACE;
                c->prop = 0xFFFFFFFFu;
                c->outlen = *(u32*)(cur + IOS_PARAMS + IOS_OUTLEN);
                c->pid = (u32)(u64)PsGetCurrentProcessId();
                if (sb) ++g_space_sysbuf; else ++g_space_nosysbuf;
                spcode_note(code, c->outlen);
                if (dctx_install(c, cur)) {
                    ++g_space_plant;
                } else {
                    dctx_discard(c);
                    c = 0;
                }
            }
        }
    }
    st = ((ntstatus(*)(void*, void*))orig)(dev, irp);
    if (!c) return st;
    if (st == (ntstatus)0x103 /* STATUS_PENDING */) {
        ++g_space_pend;
        return st;
    }
    if (NT_SUCCESS(st) || st == (ntstatus)0x80000005) ++g_space_ok;
    else ++g_space_err;
    return st;
}

static u32 find_replace(u8* buf, u32 size, const u8* old, u32 n, const u8* newb) {
    u32 i = 0, hits = 0;
    if (!n || n > size) return 0;
    while (i + n <= size) {
        if (eq(buf + i, old, n)) {
            /* Verify the store before counting it: a read-only page or a
             * mapping that refused the write must not be reported as a
             * successful identity patch.  A refused store is put back so the
             * reply is byte-identical instead of half-rewritten. */
            copy(buf + i, newb, n);
            if (eq(buf + i, newb, n)) {
                ++hits;
            } else {
                copy(buf + i, old, n);
            }
            i += n;
        } else {
            ++i;
        }
    }
    return hits;
}

/* UTF-16LE twin of find_replace.  The Storage Spaces provider and the
 * spaceport SP_DEVICE cache hold serial/model/firmware as UNICODE_STRING
 * (every second byte zero), while the disk descriptors use ASCII.  A reply
 * from either driver is therefore scanned in both encodings: the wide run is
 * generated from the same rule bytes, so no extra rule storage is needed.
 * Only all-printable-ASCII runs are widened; binary identifiers (NAA, NGUID,
 * EUI64, ATA/NVMe frames) keep their own exact vectors. */
static u32 find_replace_wide(u8* buf, u32 size, const u8* old, u32 n,
                             const u8* newb) {
    u8 o[VEC_BYTES * 2], w[VEC_BYTES * 2];
    u32 i;
    if (!n || n > VEC_BYTES) return 0;
    for (i = 0; i < n; ++i) {
        o[i * 2] = old[i];
        o[i * 2 + 1] = 0;
        w[i * 2] = newb[i];
        w[i * 2 + 1] = 0;
    }
    return find_replace(buf, size, o, n * 2, w);
}

static int text_run(const u8* b, u32 n) {
    u32 i;
    if (!n || n > VEC_BYTES) return 0;
    for (i = 0; i < n; ++i)
        if (b[i] < 0x20 || b[i] > 0x7E) return 0;
    return 1;
}

/* ---- NVIDIA GPU UUID in nvlddmkm control replies ----------------------- */

/* Rewrite the GPU UUID in one reply.  The 16-byte value is matched in both
 * the printed byte order and the GUID field order, and the "GPU-..." text is
 * matched in ASCII and UTF-16LE.  Every store is verified by find_replace, so
 * a read-only mapping cannot be counted as patched.  The matcher has no IOCTL
 * code attached: the same reply shape is patched wherever it appears. */
static u32 nv_patch_buf(u8* buf, u32 win) {
    GPU_HDR h;
    u32 hits = 0, tl, i;
    u8 oldle[16], newle[16];
    if (!buf || win < 16 || win > 0x10000u) return 0;
    if (!g_nv_have) return 0;
    copy(&h, (const void*)&g_nv_hdr, sizeof h);
    if (!h.enable) return 0;
    if (!eq(h.old16, h.new16, 16)) {
        hits += find_replace(buf, win, h.old16, 16, h.new16);
        gpu_le16(h.old16, oldle);
        gpu_le16(h.new16, newle);
        if (!eq(oldle, h.old16, 16))
            hits += find_replace(buf, win, oldle, 16, newle);
    }
    tl = h.txtlen;
    if (tl > 0 && tl < 48 && !eq(h.oldtxt, h.newtxt, tl)) {
        u8 oldn[48], newn[48];
        for (i = 0; i < tl; ++i) {
            oldn[i] = (u8)h.oldtxt[i];
            newn[i] = (u8)h.newtxt[i];
        }
        hits += find_replace(buf, win, oldn, tl, newn);
        hits += find_replace_wide(buf, win, oldn, tl, newn);
    }
    return hits;
}

/* ---- D3DKMTEscape response rewrite ------------------------------------- */
/* The hook's post stage.  It runs after dxgkrnl!NtGdiDdDDIEscape has
 * returned, in the original caller's context, so the user structure and the
 * private-data buffer were just validated and filled by the original call.
 * Only the driver-private Type 0 response is rewritten; every store is
 * verified by find_replace, and a non-user pointer is skipped. */
ntstatus nv_esc_post(void* esc, ntstatus st) {
    ESC_HDR h;
    u8* data;
    u32 size, hits;
    ++g_nv_esc_calls;
    if (!NT_SUCCESS(st) || !esc || (u64)esc >= 0x0000800000000000ull)
        return st;
    if (!g_nv_armed || !g_nv_have)
        return st;
    /* The escape ABI is a user-mode syscall (PASSIVE_LEVEL).  A kernel caller
     * at raised IRQL is left untouched: touching the response buffer there
     * could fault at DISPATCH_LEVEL. */
    if (KeGetCurrentIrql() > 0)
        return st;
    /* The original read 0x20 bytes from this pointer before doing anything
     * else, so the copy cannot fault on a successful return. */
    copy(&h, esc, sizeof h);
    if (h.Type != 0)
        return st;
    ++g_nv_esc_type0;
    if (!h.pPrivateDriverData || h.PrivateDriverDataSize < 16)
        return st;
    if ((u64)h.pPrivateDriverData >= 0x0000800000000000ull) {
        ++g_nv_esc_skip;
        return st;
    }
    size = h.PrivateDriverDataSize;
    g_nv_esc_len = size;
    if (size > 0x10000u) size = 0x10000u;
    data = (u8*)h.pPrivateDriverData;
    hits = nv_patch_buf(data, size);
    if (hits) {
        g_nv_esc_patch += hits;
        ++g_nv_esc_ok;
    }
    return st;
}

/* The detour body.  It is entered through the E9 jump with the original
 * caller's argument in rcx and the original return address on the stack, so a
 * normal nested call into the trampoline is ABI-equivalent to the original
 * invocation: the displaced prologue spills into this frame, the export body
 * runs and returns here, and the rewritten reply is returned to the caller. */
static ntstatus nv_esc_hook(void* esc) {
    typedef ntstatus (*ESC_FN)(void*);
    ESC_FN orig = (ESC_FN)g_nv_esc.tramp;
    ntstatus st;
    if (!orig) return STATUS_UNSUCCESSFUL;
    _InterlockedIncrement(&g_nv_esc_active);
    st = orig(esc);
    st = nv_esc_post(esc, st);
    _InterlockedDecrement(&g_nv_esc_active);
    return st;
}

/* The export's five-byte prologue is the only one this hook carries.  Locate
 * it in the shared table and prove the live bytes match before acpi_detour is
 * allowed to overwrite them. */
static const PROLOGUE* nv_esc_prologue(u64 target) {
    u32 i, n = (u32)(sizeof g_prologues / sizeof g_prologues[0]);
    for (i = 0; i < n; ++i) {
        if (g_prologues[i].len == 5 &&
            eq((void*)target, g_prologues[i].b, 5) &&
            g_prologues[i].b[0] == 0x48 && g_prologues[i].b[1] == 0x89 &&
            g_prologues[i].b[2] == 0x5C && g_prologues[i].b[3] == 0x24 &&
            g_prologues[i].b[4] == 0x10)
            return &g_prologues[i];
    }
    return 0;
}

static int nv_esc_install(void) {
    MOD_INFO mi;
    const PROLOGUE* pro;
    u64 target;
    u32 stage = 0;
    if (g_nv_esc_hooked) return 1;
    g_nv_esc_stage = ST_GPU_ESC_NOEXP;
    if (!module_info_by_name("dxgkrnl.sys", &mi)) return 0;
    target = image_export((void*)mi.base, mi.size, "NtGdiDdDDIEscape");
    if (!target) return 0;
    pro = nv_esc_prologue(target);
    if (!pro) { g_nv_esc_stage = ST_GPU_ESC_NOPRO; return 0; }
    g_nv_esc_base = mi.base;
    g_nv_esc_size = mi.size;
    g_nv_esc_rva = (u32)(target - mi.base);
    if (!acpi_detour(target, (void*)nv_esc_hook, &g_nv_esc, &stage)) {
        g_nv_esc_stage = (stage == ST_ACPI_NOWRITE) ? ST_GPU_ESC_NOWRITE
                                                    : ST_GPU_ESC_NOEXP;
        return 0;
    }
    g_nv_esc_hooked = 1;
    g_nv_esc_stage = ST_GPU_ESC_OK;
    /* The unload path is gated on g_any_hooked; a GPU-UUID apply may install
     * only this hook, and it must still be removed before the image goes. */
    g_any_hooked = 1;
    return 1;
}

/* The E9 is restored first, so no new caller can enter the hook; the calls
 * that already took the jump are still running in this image.  Freeing the
 * trampoline under one of them would leave it executing pool that is about to
 * be reused, and the KMD occasionally keeps an escape inside nvlddmkm for
 * longer than a single timeslice.  Wait for the counter to drain; a caller at
 * raised IRQL (where a wait thread is illegal) only reports the counter. */
static int nv_esc_drain(void) {
    long long ms = -10000LL;
    u32 i;
    if (KeGetCurrentIrql() > 0) return g_nv_esc_active == 0;
    /* Grace for a thread that has just executed the jump but has not yet
     * reached the increment. */
    KeDelayExecutionThread(0, 0, &ms);
    for (i = 0; i < 2000 && g_nv_esc_active; ++i)
        KeDelayExecutionThread(0, 0, &ms);
    return g_nv_esc_active == 0;
}

/* Remove the hook and prove the original prologue is back.  Returns 0 only
 * when our E9 is still present and could not be reverted, or when an in-flight
 * call prevented the trampoline from being freed; the caller decides whether
 * that is a stop error or a forced reboot. */
static int nv_esc_remove(void) {
    int ok = 1;
    if (g_nv_esc.installed && g_nv_esc.target && g_nv_esc.len) {
        u64 at = g_nv_esc.target;
        u8 first = *(u8*)at;
        long rel = *(long*)(at + 1);
        if (first == 0xE9 && at + 5 + rel == (u64)nv_esc_hook) {
            if (!text_write(at, g_nv_esc.orig, g_nv_esc.len) ||
                !eq((void*)at, g_nv_esc.orig, g_nv_esc.len))
                ok = 0;
        }
    }
    if (ok && !nv_esc_drain()) ok = 0;
    if (ok) {
        if (g_nv_esc.tramp) ExFreePool(g_nv_esc.tramp);
        zero(&g_nv_esc, sizeof g_nv_esc);
        g_nv_esc_hooked = 0;
        g_nv_esc_stage = 0;
    }
    return ok;
}

/* nvlddmkm device control.  This dispatch runs in the requesting thread's
 * context.  nvlddmkm completes its synchronous control IRPs before returning,
 * so the reply buffer is patched right here, before the caller resumes and
 * before the I/O manager copies a buffered reply out to user mode:
 *   METHOD_BUFFERED / METHOD_IN_DIRECT -> AssociatedIrp.SystemBuffer
 *   METHOD_OUT_DIRECT / METHOD_NEITHER  -> Irp->UserBuffer
 * A pending IRP is left alone (counted); handling it would need a completion
 * routine planted in nvlddmkm's own stack. */
static ntstatus nv_control(void* dev, void* irp) {
    u8* cur = *(u8**)((u8*)irp + IRP_CURSTK);
    void* orig = disk_orig_for(dev);
    ntstatus st;
    u8* userbuf = 0;
    u8* sysbuf = 0;
    u8 reqmode = 0;
    u32 outlen = 0, code = 0, method = 0;
    int track = 0;
    if (!orig) return STATUS_UNSUCCESSFUL;
    ++g_nv_calls;
    if (cur && g_nv_armed && g_nv_have) {
        code = *(u32*)(cur + IOS_PARAMS + IOS_CTLCODE);
        outlen = *(u32*)(cur + IOS_PARAMS + IOS_OUTLEN);
        userbuf = *(u8**)((u8*)irp + IRP_USERBUF);
        sysbuf = *(u8**)((u8*)irp + IRP_SYSBUF);
        reqmode = *(u8*)((u8*)irp + IRP_REQMODE);
        method = (code >> 2) & 3u;
        nvcode_note(code, outlen);
        track = 1;
    }
    st = ((ntstatus(*)(void*, void*))orig)(dev, irp);
    if (!track) return st;
    if (st == (ntstatus)0x103) {
        ++g_nv_pend;
        return st;
    }
    if (NT_SUCCESS(st) || st == (ntstatus)0x80000005) ++g_nv_ok;
    else ++g_nv_err;
    if (g_nv_armed && g_nv_have && reqmode == 1 &&
        outlen >= 16 && outlen <= 0x10000u &&
        (NT_SUCCESS(st) || st == (ntstatus)0x80000005)) {
        u8* buf = 0;
        u32 hits, cap, win = outlen;
        u32 info = *(u32*)((u8*)irp + IRP_INFO);
        if (info && info < win) win = info;
        if (method == 0 || method == 1) {
            buf = sysbuf;
            if (buf) ++g_nv_sysbuf;
        } else {
            buf = userbuf;
            if (buf) {
                ++g_nv_nosysbuf;
                if ((u64)buf >= 0x0000800000000000ull) buf = 0;
            }
        }
        if (buf && win >= 16) {
            ++g_nv_user;
            cap = win < NV_SAMPLE_LEN ? win : NV_SAMPLE_LEN;
            nv_capture(code, buf, cap);
            hits = nv_patch_buf(buf, win);
            if (hits) {
                g_nv_patch += hits;
                nvcode_hit(code, hits);
            }
        }
    }
    return st;
}

static void patch_buf(u8* buf, u32 win, int from_space) {
    u32 size, poff, roff, soff, i, v, hits = 0;
    if (!buf || win < 8 || win > 0x10000u) return;

    /* Fast path when the reply really is a STORAGE_DEVICE_DESCRIPTOR: Size at
     * 4; VendorIdOffset 12, ProductIdOffset 16, ProductRevisionOffset 20,
     * SerialNumberOffset 24.  Offsets are checked with subtraction.  A reply
     * smaller than a descriptor simply skips this pass; the exact-run scan
     * below still covers identify blocks and VPD pages. */
    size = *(u32*)(buf + 4);
    if (size >= 36 && size <= win) {
        poff = *(u32*)(buf + 16);
        roff = *(u32*)(buf + 20);
        soff = *(u32*)(buf + 24);
        for (i = 0; i < g_rule_count; ++i) {
            RULE* r = &g_rules[i];
            if (r->serial_len && soff < size &&
                r->serial_len <= size - soff &&
                eq(buf + soff, r->old_serial, r->serial_len)) {
                copy(buf + soff, r->new_serial, r->serial_len);
                ++hits;
            }
            if (r->model_len && poff < size &&
                r->model_len <= size - poff &&
                eq(buf + poff, r->old_model, r->model_len)) {
                copy(buf + poff, r->new_model, r->model_len);
                ++hits;
            }
            if (r->rev_len && roff < size &&
                r->rev_len <= size - roff &&
                eq(buf + roff, r->old_rev, r->rev_len)) {
                copy(buf + roff, r->new_rev, r->rev_len);
                ++hits;
            }
        }
    }

    /* Exact same-length search over the whole bounded window.  This does not
     * depend on any header layout, so it works when the offsets are zero or the
     * reply is not the plain descriptor.  Where the pass above already wrote,
     * the old bytes are gone, so nothing is counted twice. */
    for (i = 0; i < g_rule_count; ++i) {
        RULE* r = &g_rules[i];
        u32 h = 0;
        if (r->serial_len)
            h += find_replace(buf, win, r->old_serial, r->serial_len,
                              r->new_serial);
        if (r->model_len)
            h += find_replace(buf, win, r->old_model, r->model_len,
                              r->new_model);
        if (r->rev_len)
            h += find_replace(buf, win, r->old_rev, r->rev_len,
                              r->new_rev);
        /* Binary / alternate-encoding vectors: NVMe Identify Controller and
         * Namespace frames, ATA IDENTIFY words, SCSI VPD designators, the
         * storage-stack "eui.<hex>" and grouped-hex text forms, and the ATA
         * WWID.  Each is an exact same-length run, so applying it twice is a
         * no-op. */
        {
            u32 nv = r->vec_count;
            if (nv > VEC_MAX) nv = VEC_MAX;
            for (v = 0; v < nv; ++v) {
                VEC* q = &r->vec[v];
                if (q->len >= 2 && q->len <= VEC_BYTES)
                    h += find_replace(buf, win, q->oldb, q->len, q->newb);
            }
        }
        /* The same runs in UTF-16LE: the storage provider keeps its
         * UNICODE_STRING copy of serial/model/firmware and of the NAA/EUI64
         * text.  Widening is limited to runs that are entirely printable
         * ASCII; a binary identifier has no wide twin. */
        if (r->serial_len)
            h += find_replace_wide(buf, win, r->old_serial, r->serial_len,
                                   r->new_serial);
        if (r->model_len)
            h += find_replace_wide(buf, win, r->old_model, r->model_len,
                                   r->new_model);
        if (r->rev_len)
            h += find_replace_wide(buf, win, r->old_rev, r->rev_len,
                                   r->new_rev);
        {
            u32 nv = r->vec_count;
            if (nv > VEC_MAX) nv = VEC_MAX;
            for (v = 0; v < nv; ++v) {
                VEC* q = &r->vec[v];
                if (q->len >= 2 && q->len <= VEC_BYTES &&
                    text_run(q->oldb, q->len))
                    h += find_replace_wide(buf, win, q->oldb, q->len,
                                           q->newb);
            }
        }
        hits += h;
    }
    if (from_space) {
        g_space_patch += hits;
    } else {
        g_disk_hits += hits;
        g_disk_patch += hits;
    }
}

/* Runs on the I/O manager's unwind, still inside IoCompleteRequest, so the
 * system buffer holds the reply and has not been handed to the caller yet.
 * The reply is rewritten first; the completion routine that occupied this
 * frame before the hook (if any) is then called under the same conditions the
 * I/O manager would have used.  STATUS_MORE_PROCESSING_REQUIRED from that
 * routine is passed through: the original completion path then owns the IRP,
 * and the I/O manager must not unwind past it.  Overwriting the routine
 * without chaining left partmgr-forwarded volume queries half-completed and
 * CLASSPNP freed the IRP again later (bugcheck 0x44 in IoFreeIrp). */
static ntstatus disk_done(void* dev, void* irp, void* ctx) {
    DCTX* c = (DCTX*)ctx;
    void* prev_done;
    void* prev_ctx;
    u8 prev_ctl;
    u8* buf;
    u8* cur;
    u32 info, hint;
    ntstatus st, ret;
    int call_prev = 0;
    /* A filter that copies the whole IO_STACK_LOCATION into the frame below
     * (some do, instead of IoCopyCurrentIrpStackLocationToNext, which
     * deliberately omits the completion triple) propagates this routine, so
     * the I/O manager can invoke it twice for one IRP.  The routine stored in
     * frame F is called with the IRP's current stack location at F+1 (and
     * with the DeviceObject held in that frame); the propagated copy sits in
     * F-1 and runs first with the current location at F, i.e. exactly at the
     * frame we replaced.  Only the F invocation may patch, chain and free:
     * the copy runs with a DeviceObject that does not belong to the saved
     * completion routine, and freeing the context there left the real frame's
     * completion unserviced (CLASSPNP then freed the packet twice, 0x44).
     * The irp compare also protects a slot that was recycled between calls. */
    if (!c || c->irp != irp || !c->frame) return STATUS_SUCCESS;
    cur = *(u8**)((u8*)irp + IRP_CURSTK);
    if (!cur || cur != c->frame + IOS_SIZE) return STATUS_SUCCESS;
    if (_InterlockedExchange(&c->finished, 1) != 0) return STATUS_SUCCESS;
    if (c->kind == DK_SPACE) ++g_space_done; else ++g_disk_done;
    st = *(ntstatus*)((u8*)irp + IRP_STATUS);
    if (g_disk_armed == 1 &&
        (st >= 0 || st == (ntstatus)0x80000005 /* BUFFER_OVERFLOW */)) {
        buf = *(u8**)((u8*)irp + IRP_SYSBUF);
        info = *(u32*)((u8*)irp + IRP_INFO);
        /* The DIRECT variants keep their reply in the caller's pages; their
         * system buffer is only the request structure, so running the identity
         * scan over it would be pointless and could misread the header. */
        if (buf && c->kind != DK_SCSI_DIR && c->kind != DK_ATA_DIR) {
            hint = c->outlen;
            if (hint < 8 || hint > 0x10000u) hint = info;
            if (hint < 8 || hint > 0x10000u) hint = 0;
            if (hint && info && info < hint) hint = info;
            if (hint) {
                u64 before = c->kind == DK_SPACE ? g_space_patch : 0;
                /* The descriptor dump is a disk-path diagnostic; a spaceport
                 * reply would overwrite it with an unrelated structure. */
                if (c->kind != DK_SPACE)
                    capture_dump(buf, hint, c->prop, st);
                patch_buf(buf, hint, c->kind == DK_SPACE);
                if (c->kind == DK_SPACE)
                    spcode_hit(c->code,
                               (u32)(g_space_patch - before));
            }
        }
        /* DIRECT variants: the reply is in the caller's pages, which were
         * locked and aliased at dispatch.  The alias refers to those physical
         * pages, so it is valid from any process and at any IRQL; no process
         * check and no fresh mapping is needed here. */
        if (c->umap && c->userlen) patch_buf(c->umap, c->userlen, 0);
    }
    /* Chain the completion routine we replaced.  The I/O manager decides
     * whether to invoke a routine from its control byte and the final status:
     * success bit for NT_SUCCESS, error bit otherwise, cancel bit when
     * Irp->Cancel is set and the first two did not fire.  We forced our own
     * frame to 0xE0 so this context is always released; the saved routine is
     * called only on the paths it originally asked for. */
    prev_done = c->prev_done;
    prev_ctx  = c->prev_ctx;
    prev_ctl  = c->prev_ctl;
    if (prev_done) {
        if (st >= 0) call_prev = (prev_ctl & 0x40) != 0;
        else         call_prev = (prev_ctl & 0x80) != 0;
        if (!call_prev && *(u8*)((u8*)irp + IRP_CANCEL) &&
            (prev_ctl & 0x20))
            call_prev = 1;
    }
    ret = STATUS_SUCCESS;
    /* IofCompleteRequest invokes a completion routine with the DeviceObject
     * stored in the frame above the one that carried the routine - for a
     * caller-installed routine that is the caller's own device (the volume
     * object partmgr put there), not the disk device this hook dispatched.
     * dev is that exact argument, so pass it through unchanged. */
    if (call_prev)
        ret = ((ntstatus(*)(void*, void*, void*))prev_done)(
            dev, irp, prev_ctx);
    if (c->umap) {
        MmUnmapLockedPages(c->umap, c->mdl);
        c->umap = 0;
    }
    if (c->mdl) {
        MmUnlockPages(c->mdl);
        IoFreeMdl(c->mdl);
        c->mdl = 0;
    }
    dctx_free(c);
    return ret;
}

static void unhook_disk(void) {
    u32 i;
    int esc_ok = nv_esc_remove();
    /* If the driver is already in its unload routine, a hook that cannot be
     * reverted will point into an image that is about to be unmapped.  Force a
     * reboot while the image is still resident instead of leaving a dangling
     * E9 in dxgkrnl. */
    if (!esc_ok && g_unloading)
        KeBugCheckEx(0x109, 0x52525345u /* 'RRSE' */, g_nv_esc.target,
                     (u64)g_nv_esc_rva, (u64)g_nv_esc_size);
    g_disk_armed = 0;
    g_rule_count = 0;
    for (i = 0; i < g_dhook_count; ++i) {
        void* drv = g_dhooks[i].drv;
        if (drv) {
            void** slot = &((void**)((u8*)drv + DRV_MAJOR))[IRP_MJ_DEVICE_CONTROL];
            /* Only put the real dispatch back if our hook is still the one
             * installed.  A newer driver instance may have chained over us;
             * restoring in that case would delete its hook and leave the
             * stale layer underneath. */
            if (*slot == g_dhooks[i].hook) *slot = g_dhooks[i].orig;
        }
        if (g_dhooks[i].file) ObfDereferenceObject(g_dhooks[i].file);
        if (g_dhooks[i].top) ObfDereferenceObject(g_dhooks[i].top);
    }
    zero(g_dhooks, sizeof g_dhooks);
    g_dhook_count = 0;
    /* Keep the teardown gate set when the escape hook is still live, so a
     * later unload path retries the restore instead of skipping it. */
    g_any_hooked = esc_ok ? 0 : 1;
    g_disk_drv = 0;
    g_space_drv = 0;
    g_space_hooked = 0;
    g_nv_drv = 0;
    g_nv_hooked = 0;
    g_nv_armed = 0;
    g_nv_have = 0;
    zero(&g_nv_hdr, sizeof g_nv_hdr);
    g_pdo_count = 0;
    zero(g_pdo, sizeof g_pdo);
    g_gate_n = 0;
    g_gate_ok = 0;
    g_gate_bad = 0;
    zero(g_gate, sizeof g_gate);
    g_disk_hooked = 0;
}

/* ---- persistent disk identity (RAM patch) ------------------------------ */
/* Park mode unloads this image, so the IRP hook above cannot survive into the
 * game session.  The strings EAC reads are not produced by classpnp on every
 * call, though: the storage stack keeps cached copies inside pool memory
 * (classpnp's device descriptor, storport's RAID unit extension, the miniport
 * inquiry/identify buffers, and whatever else points at them).  Patch those
 * copies in place before park.  They are ordinary pool memory, so the edit
 * outlives the unload and no image remains for an anti-cheat to name.
 *
 * Enumeration is deliberately redundant: the device-object chain is walked
 * from every \Device\HarddiskN\DR0, each device extension and the pool buffers
 * it points at are scanned, and SystemBigPoolInformation supplies allocations
 * that are not reachable from the chain.  The replacement only fires on an
 * exact, token-bounded ASCII/UTF-16 run of the recorded original, so a random
 * binary field is not touched. */
#define RAM_PAGE        0x1000u
#define RAM_EXT_WINDOW  0x10000u
#define RAM_PTR_WINDOW  0x2000u
#define RAM_BUF_WINDOW  0x8000u
#define RAM_RANGE_CAP   0x4000000u
#define RAM_MAX_TARGETS 512u
#define RAM_MAX_PAIRS   256u
#define RAM_MAX_SEEN    1024u
#define RAM_MIN_LEN     6u
#define RAM_POOL_MIN    0x40u
#define RAM_POOL_MAX_ALLOC 0x40000u
#define RAM_POOL_BUDGET 0x10000000u
/* The GPU UUID lives in a large nvlddmkm object and the pool table lists
 * allocations in no useful order, so the GPU pass gets a much wider sweep:
 * otherwise it stops after the first few hundred allocations (the disk vectors
 * only need the storage stack, which is reached directly, so they keep the
 * small caps and the short run time). */
#define GPU_SCAN_TARGETS   100000u
#define GPU_POOL_MAX_ALLOC 0x1000000u
#define GPU_POOL_BUDGET    0x80000000ull
#define RAM_TAG         0x64535252u     /* 'RRdS' */

/* A SystemBigPoolInformation entry, as returned in kernel mode:
 * { VirtualAddress, Size, Tag, Flags }.  The address is the page base of the
 * allocation. */
typedef struct { u64 addr; u64 size; u32 tag; u32 pad; } BIGPOOL_ENT;

/* Pool tag built in memory order, independent of how the compiler packs a
 * multi-character literal: TAG4('N','V','R','M') is the ULONG whose little-
 * endian bytes are "NVRM".  This is the form SystemBigPoolInformation
 * reports. */
#define TAG4(a, b, c, d) ((u32)(u8)(a) | ((u32)(u8)(b) << 8) | \
                          ((u32)(u8)(c) << 16) | ((u32)(u8)(d) << 24))

typedef struct {
    u32 len;                /* bytes, both encodings                       */
    u8  wide;               /* 1: oldb/newb are UTF-16LE                    */
    u8  nobound;            /* 1: skip the token-boundary test (fixed-width
                             *    binary field, e.g. NVMe Identify strings)  */
    u8  oldb[192];
    u8  newb[192];
} RAM_PAIR;

typedef struct {
    RAM_PAIR pairs[RAM_MAX_PAIRS];
    u32 npairs;
    u32 maxlen;
    u32 target;
    u32 max_targets;        /* allocation cap; the GPU pass raises it       */
    u32 max_alloc;          /* largest single big-pool block to scan        */
    u64  hits;
    u64  bytes;
    u64  ro_skip;
    u64  ro_write;
    u64  budget;            /* byte budget for the pool table               */
    u64  seen[RAM_MAX_SEEN];
    u32 nseen;
    u64  deadline;          /* KeQueryUnbiasedInterruptTime ticks, 0 = no limit     */
    int  abort;             /* set once the deadline passes                 */
    int  gpu;               /* GPU pass: the pool tag policy is NVIDIA      */
    int  acpi;              /* ACPI sweep: the pool tag policy is acpi.sys  */
} RAM_SCAN;

static RAM_SCAN g_ram;

/* One page plus enough look-ahead to catch a string that straddles a page
 * boundary.  The private copy is the only thing the matcher reads, so the live
 * range is touched solely through ram_safe_read/ram_write_ok below. */
static u8 g_ram_page[RAM_PAGE + 0x400];

/* Write allow-list.  Reads are harmless (MmCopyMemory faults are handled), but
 * a store into memory the sweep does not own is not: a device extension holds
 * MmMapIoSpace bases and other non-pool pointers, and following one of those
 * into a controller BAR, a system PTE page or an image mapping is a hard reset
 * with no dump, not a bugcheck.  The walk therefore still *reads* whatever it
 * can reach, but a replacement is only committed inside a range proven to be
 * pool: the device-extension windows this driver is handed by the I/O manager
 * (depth 0) and every SystemBigPoolInformation allocation.  Everything else -
 * MMIO, system PTEs, page tables, loaded images - is read-only for the sweep. */
#define RAM_TRUST_MAX 8192u
typedef struct { u64 addr; u64 size; } RAM_TRUST;
static RAM_TRUST g_trust[RAM_TRUST_MAX];
static u32 g_trust_n;

static void ram_trust_add(u64 a, u64 n) {
    if (!a || !n || g_trust_n >= RAM_TRUST_MAX) return;
    g_trust[g_trust_n].addr = a;
    g_trust[g_trust_n].size = n;
    ++g_trust_n;
}
/* True when [a, a+n) lies wholly inside one trusted pool range. */
static int ram_trust_has(u64 a, u32 n) {
    u32 i;
    for (i = 0; i < g_trust_n; ++i) {
        u64 s = g_trust[i].addr, z = g_trust[i].size;
        if (a >= s && a + (u64)n <= s + z) return 1;
    }
    return 0;
}

static u32 ram_safe_read(void* dst, u64 src, u32 n) {
    MM_COPY_ADDRESS a;
    u64 got = 0;
    if (!dst || !n) return 0;
    a.VirtualAddress = (void*)src;
    if (!NT_SUCCESS(MmCopyMemory(dst, a, n, MM_COPY_MEMORY_VIRTUAL, &got)))
        return (u32)got;
    return (u32)got;
}

static int ram_kva(u64 p) {
    return p >= 0xFFFF800000000000ull && p < 0xFFFFFFFFFFFFFFFFull;
}
static int ram_alnum(u32 c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z');
}

/* Token boundaries keep a short replacement (a firmware revision, say) from
 * landing inside an unrelated alphanumeric field in the same buffer. */
static int ram_bounded(const u8* p, u32 pos, u32 n, u32 span, int wide) {
    if (wide) {
        if (pos >= 2) {
            u16 c = *(const u16*)(p - 2);
            if (!(c >> 8) && ram_alnum(c & 0xFF)) return 0;
        }
        if (pos + n + 2 <= span) {
            u16 c = *(const u16*)(p + n);
            if (!(c >> 8) && ram_alnum(c & 0xFF)) return 0;
        }
        return 1;
    }
    if (pos > 0 && ram_alnum(p[-1])) return 0;
    if (pos + n < span && ram_alnum(p[n])) return 0;
    return 1;
}

/* MmCopyMemory reads through a read-only PTE without complaint, but a plain
 * store to the same page raises bugcheck 0xBE (attempted write to read-only
 * memory) before any SEH handler can run.  The storage stack keeps some of its
 * copies in read-only pages (mapped views, image data), so the shadow write
 * must ask the hardware first.  Walk the live page tables through CR3 and
 * report the leaf state: 2 when present and writable, 1 when present but
 * read-only, 0 when not present or the walk failed.  Every frame read here was
 * reached through a present parent entry, so the physical read cannot touch an
 * invalid page. */
static int ram_pte_state(u64 va, int* large) {
    u64 cr3, table, entry;
    u32 levels = 4, shift = 39, i;
    MM_COPY_ADDRESS a;
    u64 got;
    if (large) *large = 0;
    if (!ram_kva(va)) return 0;
    cr3 = __readcr3() & 0x000FFFFFFFFFF000ull;
    /* CR4.LA57 selects five-level paging; the walk then starts at bit 48. */
    if (__readcr4() & (1ull << 12)) { levels = 5; shift = 48; }
    table = cr3;
    for (i = 0; i < levels; ++i) {
        u64 at = table + (u64)((va >> shift) & 0x1FF) * 8;
        got = 0;
        a.PhysicalAddress.LowPart = (u32)at;
        a.PhysicalAddress.HighPart = (long)(at >> 32);
        if (!NT_SUCCESS(MmCopyMemory(&entry, a, 8, MM_COPY_MEMORY_PHYSICAL,
                                     &got)) || got != 8)
            return 0;
        if (!(entry & 1)) return 0;              /* not present / transition */
        if (i + 1 == levels) return (entry & 2) ? 2 : 1;
        if (entry & 0x80) {                      /* 1G/2M leaf */
            if (large) *large = 1;
            return (entry & 2) ? 2 : 1;
        }
        table = entry & 0x000FFFFFFFFFF000ull;
        shift -= 9;
    }
    return 0;
}

/* Return the store decision for a live range: RAM_W_OK when both ends are
 * writable, RAM_W_RO when present but read-only, RAM_W_BAD when unmapped.  The
 * snapshot proved the range readable a moment ago; a freed large-page
 * allocation can still lose its mapping between the copy and the store, and a
 * direct write to an unmapped page is a bugcheck.  *large is set when either
 * end sits in a 1G/2M page: an MDL built over such a range would resolve the
 * wrong frame, so the caller leaves it alone. */
#define RAM_W_BAD 0
#define RAM_W_RO  1
#define RAM_W_OK  2
static int ram_write_state(u8* p, u32 n, int* large) {
    u8 tmp[1];
    u64 got = 0;
    MM_COPY_ADDRESS a;
    int s1, s2, l1 = 0, l2 = 0;
    if (large) *large = 0;
    if (!p || !n) return RAM_W_BAD;
    a.VirtualAddress = p;
    if (!NT_SUCCESS(MmCopyMemory(tmp, a, 1, MM_COPY_MEMORY_VIRTUAL, &got)) ||
        got != 1)
        return RAM_W_BAD;
    a.VirtualAddress = p + n - 1;
    got = 0;
    if (!NT_SUCCESS(MmCopyMemory(tmp, a, 1, MM_COPY_MEMORY_VIRTUAL, &got)) ||
        got != 1)
        return RAM_W_BAD;
    s1 = ram_pte_state((u64)p, &l1);
    s2 = ram_pte_state((u64)(p + n - 1), &l2);
    if (!s1 || !s2) return RAM_W_BAD;
    if (large) *large = (l1 || l2);
    return (s1 == 2 && s2 == 2) ? RAM_W_OK : RAM_W_RO;
}

/* A present read-only page below the kernel image has no file backing: it is a
 * pool or system-PTE page the storage stack mapped read-only (an MDL view, a
 * cached inquiry buffer).  Toggling CR0.WP used to make such a page writable,
 * but that write faults on this platform, so map the same physical page through
 * an MDL and write the writable alias instead: the store updates the shared
 * page, so the storage stack's own view sees the new bytes - this is exactly
 * the copy that survives park, when the IRP hook is unloaded.  Pages at or
 * above the image base are loaded-module mappings; writing those would dirty
 * the mapped file, so they are refused.  Every failure path returns 0 (the
 * caller counts a skip), so a page that cannot be aliased never bugchecks. */
#define RAM_IMAGE_BASE 0xFFFFF80000000000ull
#define RAM_KERNEL_MODE 0u
#define RAM_MM_CACHED   1u
#define RAM_PAGE_PRIO   0x10u
static int ram_force_write(u8* dst, const u8* src, u32 n) {
    void* mdl;
    u8* map;
    if (!dst || !src || !n || (u64)dst + n > RAM_IMAGE_BASE) return 0;
    if (!ram_trust_has((u64)dst, n)) return 0;
    mdl = IoAllocateMdl(dst, n, 0, 0, 0);
    if (!mdl) return 0;
    MmBuildMdlForNonPagedPool(mdl);
    map = (u8*)MmMapLockedPagesSpecifyCache(mdl, RAM_KERNEL_MODE, RAM_MM_CACHED,
                                            0, 0, RAM_PAGE_PRIO);
    if (!map) {
        IoFreeMdl(mdl);
        return 0;
    }
    /* The alias must describe the same physical page before we trust it with a
     * store; a wrong frame from an unexpected mapping would otherwise corrupt
     * unrelated memory. */
    if (RtlCompareMemory(map, dst, n) != n) {
        MmUnmapLockedPages(map, mdl);
        IoFreeMdl(mdl);
        return 0;
    }
    copy(map, src, n);
    MmUnmapLockedPages(map, mdl);
    IoFreeMdl(mdl);
    return 1;
}

/* Write policies for the sweep.  Reads are always allowed (MmCopyMemory
 * handles a stale address); a store needs one of these proofs:
 *   RAM_RW_NONE  the range is listed in the big-pool trust table
 *   RAM_RW_EXT   the I/O manager handed this device extension to us
 *   RAM_RW_POOL  this exact big-pool allocation is still live (see below) */
#define RAM_RW_NONE 0
#define RAM_RW_EXT  1
#define RAM_RW_POOL 2

/* Fetch and parse the live big-pool table.  Returns the buffer the caller
 * frees, and points *out at the first entry; *out was left null and the return
 * value is null when the query failed.  The count is only trusted when the
 * first address looks like a page-aligned kernel pointer (the same defensive
 * parse the sweep has always used). */
static u8* ram_bpool_fetch(BIGPOOL_ENT** out, u32* out_n, u32* out_cap) {
    u32 cap = 1u << 20, tries, need = 0;
    u8* buf = 0;
    ntstatus st = 0;
    *out = 0;
    *out_n = 0;
    if (out_cap) *out_cap = 0;
    for (tries = 0; tries < 4; ++tries) {
        if (buf) ExFreePool(buf);
        buf = (u8*)ExAllocatePoolWithTag(0, cap, RAM_TAG);
        if (!buf) buf = (u8*)ExAllocatePoolWithTag(1, cap, RAM_TAG);
        if (!buf) return 0;
        need = 0;
        st = NtQuerySystemInformation(0x42 /* SystemBigPoolInformation */,
                                      buf, cap, &need);
        if (st != (ntstatus)0xC0000004) break;
        if (need <= cap) cap = cap * 2;
        else cap = need + 0x10000u;
        if (cap > 0x4000000u) cap = 0x4000000u;
    }
    if (!NT_SUCCESS(st)) {
        if (buf) ExFreePool(buf);
        return 0;
    }
    {
        u32 count = *(u32*)buf;
        u32 max, hdr = 8;
        BIGPOOL_ENT* e = (BIGPOOL_ENT*)(buf + hdr);
        if (!count || !ram_kva(e->addr) || (e->addr & 0xFFF)) {
            hdr = 4;
            e = (BIGPOOL_ENT*)(buf + hdr);
        }
        max = cap > hdr ? (cap - hdr) / (u32)sizeof(BIGPOOL_ENT) : 0;
        if (!count || count > max) count = max;
        if (!count || !ram_kva(e->addr) || (e->addr & 0xFFF)) count = 0;
        if (count > 200000u) count = 200000u;
        *out = e;
        *out_n = count;
        if (out_cap) *out_cap = cap;
    }
    return buf;
}

/* Tags that legitimately hold a cached identity for the pass in progress.  The
 * sweep is asked to rewrite serial/model/firmware copies (or, for ACPI, table
 * headers) that the owning driver keeps in pool, so a big-pool allocation
 * owned by anything else must not be written even when its bytes still match:
 * the snapshot can be seconds old and a freed inquiry buffer is exactly the
 * memory the pool hands to the next owner.  The GPU pass has its own owner set
 * (nvlddmkm) and the ACPI pass only acpi.sys, whose Acp? tags hold the table
 * copy GetSystemFirmwareTable serves. */
static int ram_pool_tag_ok(const RAM_SCAN* s, u32 tag) {
    u32 c0 = tag & 0xFF, c1 = (tag >> 8) & 0xFF;
    u32 c2 = (tag >> 16) & 0xFF, c3 = (tag >> 24) & 0xFF;
    if (s->gpu)
        return tag == TAG4('N', 'V', 'R', 'M') ||
               (c0 == 'N' && c1 == 'v' && c2 == 'L');
    if (s->acpi)
        return c0 == 'A' && c1 == 'c' && c2 == 'p';
    if (tag == TAG4('C', 'P', 'n', 'p') ||      /* classpnp transfer packets  */
        tag == TAG4('D', 'i', 'c', 't') ||      /* storport dictionary        */
        tag == TAG4('N', 'v', 'm', 'e') ||      /* stornvme identify/queue    */
        tag == TAG4('S', 't', 'E', 'l') ||      /* storport error records     */
        tag == TAG4('S', 't', 'T', 'c'))        /* storport trace context     */
        return 1;
    if (c0 == 'S' && c1 == 'c') return 1;       /* classpnp Sc??              */
    if (c0 == 'P' && (c1 == 'm' || c1 == 'l')) return 1; /* partmgr Pm??,
                                                 * storport Pl??             */
    if (c0 == 'R' && c1 == 'a') return 1;       /* storport Ra??              */
    if (c0 == 'V' && (c1 == 'm' ||
        (c1 == 'M' && !(c2 == 'd' && c3 == 'l')))) return 1;
                                                /* volmgr Vm??/VM??; not the
                                                 * verifier's nt!Vf VMdl     */
    if (c0 == 'V' && c1 == 'o' && c2 == 'S') return 1;
                                                /* volsnap VoS?               */
    if (c0 == 'S' && c1 == 'p') return 1;       /* spaceport Sp??             */
    return 0;
}

/* True when the snapshot entry is still a live big-pool allocation with the
 * same base, size and tag.  A big-pool write is committed only after this
 * re-query: the snapshot was taken before the device-tree walk, and the block
 * can be freed and reused (a storage query buffer is freed on every IOCTL)
 * before the match is written.  A store into the next owner - especially the
 * memory manager's store pages - is pool corruption, not a failed patch. */
static int ram_bpool_live(const BIGPOOL_ENT* bp) {
    BIGPOOL_ENT* e = 0;
    u32 n = 0, i;
    u8* buf;
    int ok = 0;
    if (!bp || !bp->addr || !bp->size) return 0;
    buf = ram_bpool_fetch(&e, &n, 0);
    if (!buf) return 0;
    for (i = 0; i < n; ++i) {
        if ((e[i].addr & ~0xFFFull) == (bp->addr & ~0xFFFull) &&
            e[i].size == bp->size && e[i].tag == bp->tag) {
            ok = 1;
            break;
        }
    }
    ExFreePool(buf);
    return ok;
}

/* Match against the private snapshot and mirror each replacement into the
 * live page.  Only the mirror is re-checked: the matcher never dereferences
 * candidate memory. */
static u32 ram_replace(RAM_SCAN* s, u8* snap, u8* live, u32 span,
                       const RAM_PAIR* q, u8 rw, const BIGPOOL_ENT* bp) {
    u32 pos = 0, hits = 0;
    u32 step = q->wide ? 2 : 1;
    if (!snap || span < q->len + 2) return 0;
    while (pos + q->len + step <= span) {
        u8* p = snap + pos;
        if (p[0] == q->oldb[0] && (!q->wide || p[1] == 0) &&
            RtlCompareMemory(p, q->oldb, q->len) == q->len &&
            (q->nobound || ram_bounded(p, pos, q->len, span, q->wide))) {
            copy(p, q->newb, q->len);
            if (live) {
                int large = 0;
                int st;
                int allowed = 1;
                u8 now[192];
                /* A copy that is not inside verified pool is left alone: the
                 * matcher can reach it, the store must not.  A device
                 * extension is pool by construction; a big-pool range needs an
                 * owner tag from the pass allow-list, the same live bytes the
                 * snapshot matched, and a fresh liveness proof; every other
                 * target needs an entry in the big-pool trust table. */
                if (rw == RAM_RW_POOL) {
                    u64 at = (u64)(live + pos);
                    allowed = bp && at >= bp->addr &&
                              at + q->len <= bp->addr + bp->size &&
                              ram_pool_tag_ok(s, bp->tag) &&
                              ram_safe_read(now, at, q->len) == q->len &&
                              RtlCompareMemory(now, q->oldb, q->len) == q->len &&
                              ram_bpool_live(bp);
                } else if (rw == RAM_RW_NONE) {
                    allowed = ram_trust_has((u64)(live + pos), q->len);
                }
                if (!allowed) {
                    ++s->ro_skip;
                    pos += q->len;
                    continue;
                }
                st = ram_write_state(live + pos, q->len, &large);
                if (st == RAM_W_OK) {
                    copy(live + pos, q->newb, q->len);
                    ++hits;
                } else if (st == RAM_W_RO && !large &&
                           ram_force_write(live + pos, q->newb, q->len)) {
                    ++hits;
                    ++s->ro_write;
                } else {
                    ++s->ro_skip;
                }
            }
            pos += q->len;
        } else {
            pos += step;
        }
    }
    return hits;
}

/* Scan one range in page-sized chunks, aligned to real page boundaries so a
 * chunk can never read past a page that was not part of the copy.  A chunk
 * that ends on a boundary carries a short look-ahead into the next page so a
 * string that straddles the boundary is still found. */
static void ram_range(RAM_SCAN* s, u8* base, u32 size, u8 rw,
                      const BIGPOOL_ENT* bp) {
    u64 cur, end;
    if (!base || !size || s->abort) return;
    if (size > RAM_RANGE_CAP) size = RAM_RANGE_CAP;
    ++s->target;
    cur = (u64)base;
    end = cur + size;
    while (cur < end) {
        u64 page_end = (cur & ~(u64)(RAM_PAGE - 1)) + RAM_PAGE;
        u64 stop = page_end < end ? page_end : end;
        u32 span = (u32)(stop - cur);
        u32 look = 0, got, i;
        /* The sweep runs inside a dispatch at PASSIVE_LEVEL; a pathological
         * pointer graph must not hold the caller here for minutes. */
        if (s->deadline && KeQueryUnbiasedInterruptTime() > s->deadline) {
            s->abort = 1;
            return;
        }
        if (s->maxlen > 1 && page_end < end) {
            u64 avail = end - page_end;
            look = s->maxlen - 1;
            if ((u64)look > avail) look = (u32)avail;
        }
        got = ram_safe_read(g_ram_page, cur, span + look);
        if (got) {
            s->bytes += span;
            for (i = 0; i < s->npairs; ++i)
                s->hits += ram_replace(s, g_ram_page, (u8*)cur, got,
                                       &s->pairs[i], rw, bp);
        }
        cur = stop;
    }
}

static void ram_pair_add_x(RAM_SCAN* s, const u8* oldb, const u8* newb,
                           u32 n, int wide, int nobound) {
    RAM_PAIR* p;
    u32 i;
    if (!n || n < RAM_MIN_LEN || s->npairs >= RAM_MAX_PAIRS) return;
    p = &s->pairs[s->npairs++];
    p->wide = (u8)(wide ? 1 : 0);
    p->nobound = (u8)(nobound ? 1 : 0);
    if (wide) {
        if (n * 2 > sizeof p->oldb) { --s->npairs; return; }
        p->len = n * 2;
        for (i = 0; i < n; ++i) {
            p->oldb[i * 2] = oldb[i];
            p->oldb[i * 2 + 1] = 0;
            p->newb[i * 2] = newb[i];
            p->newb[i * 2 + 1] = 0;
        }
    } else {
        if (n > sizeof p->oldb) { --s->npairs; return; }
        p->len = n;
        copy(p->oldb, oldb, n);
        copy(p->newb, newb, n);
    }
    if (p->len > s->maxlen) s->maxlen = p->len;
}
static void ram_pair_add(RAM_SCAN* s, const u8* oldb, const u8* newb,
                         u32 n, int wide) {
    ram_pair_add_x(s, oldb, newb, n, wide, 0);
}

/* Follow pool pointers found in the first RAM_PTR_WINDOW bytes of a buffer and
 * scan the targets too.  This reaches the descriptor/NVMe buffers that the
 * extension only references. */
static void ram_tree(RAM_SCAN* s, u64 addr, u32 size, u32 depth) {
    u32 i, follow;
    if (!addr || !size || depth > 3 || s->target >= s->max_targets) return;
    if (s->abort) return;
    for (i = 0; i < s->nseen; ++i) {
        u64 d = addr > s->seen[i] ? addr - s->seen[i] : s->seen[i] - addr;
        if (d < 0x40) return;
    }
    if (s->nseen < RAM_MAX_SEEN) s->seen[s->nseen++] = addr;
    /* The I/O manager handed us this address (DeviceObject->DeviceExtension),
     * so it is pool by construction: allow writes here.  Targets reached by
     * following a pointer inside it are not, and only become writable if they
     * also appear in SystemBigPoolInformation. */
    if (depth == 0) ram_trust_add(addr, size);
    ram_range(s, (u8*)addr, size, depth == 0 ? RAM_RW_EXT : RAM_RW_NONE, 0);
    /* The first-level target is a device extension: the miniport's identify
     * buffer pointer can sit anywhere in it, not just in the first two pages,
     * so follow pointers across the whole window there.  Deeper targets are
     * ordinary buffers, where the first pages are enough and unlimited
     * following would multiply the walk. */
    follow = (depth == 0 && size > RAM_PTR_WINDOW) ? size : RAM_PTR_WINDOW;
    if (follow > size) follow = size;
    for (i = 0; i + 8 <= follow; i += 8) {
        u64 q = 0;
        if (s->target >= s->max_targets) break;
        if (ram_safe_read(&q, addr + i, 8) != 8) break;
        if (!ram_kva(q) || (q & 7)) continue;
        if (q >= addr && q < addr + 0x2000) continue;
        ram_tree(s, q, RAM_BUF_WINDOW, depth + 1);
    }
}

/* Every device object above the storage PDO (partmgr, disk/classpnp and any
 * vendor filter) keeps its extension in pool; walk up from each named disk. */
static void ram_storage_stack(RAM_SCAN* s) {
    u32 idx;
    for (idx = 0; idx < 16 && s->target < s->max_targets; ++idx) {
        wchar name[64];
        USTR us;
        void* file = 0;
        void* dev = 0;
        void* cur;
        u32 p = 0, n = 0, guard;
        char num[4];
        u32 v = idx;

        put_ascii(name, &p, "\\Device\\Harddisk");
        do { num[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
        while (n) name[p++] = (wchar)num[--n];
        put_ascii(name, &p, "\\DR0");
        name[p] = 0;

        us.Length = (u16)(wlen(name) * 2);
        us.MaximumLength = us.Length;
        us.Buffer = name;
        if (!NT_SUCCESS(IoGetDeviceObjectPointer(&us, 0x80, &file, &dev)) ||
            !dev) {
            if (file) ObfDereferenceObject(file);
            continue;
        }
        /* The inquiry/identify cache that classpnp rebuilds the live descriptor
         * from lives in the miniport unit extension attached *below* the disk
         * FDO.  AttachedDevice only walks up into partmgr and the volume, so
         * reach the attachment base first and scan its extension with highest
         * priority; otherwise the FDO's many pointer fields can exhaust the
         * target budget before the cache below is ever touched. */
        {
            void* base = IoGetDeviceAttachmentBaseRef(dev);
            if (base) {
                void* bext = *(void**)((u8*)base + DEV_EXT);
                if (bext) ram_tree(s, (u64)bext, RAM_EXT_WINDOW, 0);
                ObfDereferenceObject(base);
            }
        }
        cur = dev;
        for (guard = 0; cur && guard < 16; ++guard) {
            void* ext = *(void**)((u8*)cur + DEV_EXT);
            if (ext) ram_tree(s, (u64)ext, RAM_EXT_WINDOW, 0);
            cur = *(void**)((u8*)cur + DEV_ATTACHED);
        }
        if (file) ObfDereferenceObject(file);
    }
}

/* Big-pool allocations that the device chain does not reach.  Only
 * allocations owned by the pass in progress are scanned at all: the storage
 * pass never reads the NVIDIA or ACPI blocks (and never the memory manager's
 * store pages), the GPU pass reads only nvlddmkm, and the ACPI pass only
 * acpi.sys.  A write is committed only after the content and liveness checks
 * in ram_replace.  The budget and deadline bound the walk. */
static void ram_big_pool(RAM_SCAN* s) {
    BIGPOOL_ENT* e;
    u32 count = 0, cap = 0, i;
    u8* buf = ram_bpool_fetch(&e, &count, &cap);
    if (!buf) return;
    for (i = 0; i < count; ++i) {
        u64 a = e[i].addr & ~0xFFFull;
        u64 z = e[i].size;
        if (!ram_kva(a) || z < RAM_POOL_MIN || z > s->max_alloc)
            continue;
        if (a >= (u64)buf && a < (u64)buf + cap) continue;
        if (!ram_pool_tag_ok(s, e[i].tag)) continue;
        if (s->bytes >= s->budget || s->abort) break;
        /* The whole allocation is scanned so the matcher can see every
         * cached identity; the write policy (live content plus a fresh
         * liveness query) is applied per match by ram_replace. */
        ram_range(s, (u8*)a, (u32)z, RAM_RW_POOL, &e[i]);
    }
    ExFreePool(buf);
}

/* ATA IDENTIFY DEVICE stores text fields as 16-bit big-endian words, so in
 * little-endian memory every character pair is swapped ("98TB" -> "89BT").
 * The miniport's cached identify buffer therefore holds the serial/model/fw in
 * that form, while classpnp's normalized descriptor is plain ASCII.  Adding the
 * swapped pair lets the sweep reach the actual source the port re-reads after
 * park, not just the classpnp copy that the live IOCTL never consults. */
static void ram_pair_add_swapped(RAM_SCAN* s, const u8* oldb, const u8* newb,
                                 u32 n) {
    u8 o[192], w[192];
    u32 i;
    if (!n || n > sizeof o) return;
    for (i = 0; i + 1 < n; i += 2) {
        o[i] = oldb[i + 1];
        o[i + 1] = oldb[i];
        w[i] = newb[i + 1];
        w[i + 1] = newb[i];
    }
    if (n & 1) {
        o[n - 1] = oldb[n - 1];
        w[n - 1] = newb[n - 1];
    }
    ram_pair_add(s, o, w, n, 0);
}

/* Storage Spaces keeps its own copy of the physical-disk identity in the
 * spaceport stack: one SP_DEVICE per disk, read by smphost, not by the disk
 * stack walked above.  Walk the spaceport device extension and the pool
 * objects it references so the sweep can reach that cached copy too.  A write
 * still needs a trusted range (the extension itself, or a SystemBigPool
 * allocation), so a stale pointer can only be read here. */
static void ram_spaceport(RAM_SCAN* s) {
    static const wchar nm[] = L"\\Device\\Spaceport";
    USTR us;
    void* file = 0;
    void* dev = 0;
    void* ext;
    u32 guard;
    us.Length = (u16)(wlen(nm) * 2);
    us.MaximumLength = us.Length;
    us.Buffer = (wchar*)nm;
    if (!NT_SUCCESS(IoGetDeviceObjectPointer(&us, 0x80, &file, &dev)) || !dev) {
        if (file) ObfDereferenceObject(file);
        return;
    }
    ext = *(void**)((u8*)dev + DEV_EXT);
    if (ext) ram_tree(s, (u64)ext, RAM_EXT_WINDOW, 0);
    for (guard = 0; dev && guard < 16; ++guard) {
        void* e = *(void**)((u8*)dev + DEV_EXT);
        if (e) ram_tree(s, (u64)e, RAM_EXT_WINDOW, 0);
        dev = *(void**)((u8*)dev + DEV_ATTACHED);
    }
    if (file) ObfDereferenceObject(file);
}

static ntstatus do_disk_ram(const RULE* rules, u32 n, REP* r) {
    u32 i, v;
    int gpu_pass = 0;
    int acpi_pass = 0;
    zero(&g_ram, sizeof g_ram);
    g_trust_n = 0;
    /* 15 s of 100 ns ticks.  The real sweep finishes in a few seconds; the
     * limit only bounds a runaway pointer graph or a huge pool table. */
    g_ram.deadline = KeQueryUnbiasedInterruptTime() + 150000000ull;
    /* The GPU sweep is asked for a much larger budget than the storage sweep:
     * its value sits in a big nvlddmkm object, not in the storage stack the
     * walkers below reach directly.  The host marks that rule with bit 31;
     * bit 30 marks the ACPI cached-table sweep, which reads only acpi.sys. */
    g_ram.max_targets = RAM_MAX_TARGETS;
    g_ram.max_alloc = RAM_POOL_MAX_ALLOC;
    g_ram.budget = RAM_POOL_BUDGET;
    for (i = 0; i < n; ++i) {
        const RULE* x = &rules[i];
        if (x->flags & 0x80000000u) {
            gpu_pass = 1;
            g_ram.max_targets = GPU_SCAN_TARGETS;
            g_ram.max_alloc = GPU_POOL_MAX_ALLOC;
            g_ram.budget = GPU_POOL_BUDGET;
            g_ram.deadline = KeQueryUnbiasedInterruptTime() + 120000000ull;
        }
        if (x->flags & 0x40000000u) acpi_pass = 1;
        ram_pair_add(&g_ram, x->old_serial, x->new_serial, x->serial_len, 0);
        ram_pair_add(&g_ram, x->old_serial, x->new_serial, x->serial_len, 1);
        ram_pair_add_swapped(&g_ram, x->old_serial, x->new_serial,
                             x->serial_len);
        ram_pair_add(&g_ram, x->old_model, x->new_model, x->model_len, 0);
        ram_pair_add(&g_ram, x->old_model, x->new_model, x->model_len, 1);
        ram_pair_add_swapped(&g_ram, x->old_model, x->new_model, x->model_len);
        ram_pair_add(&g_ram, x->old_rev, x->new_rev, x->rev_len, 0);
        ram_pair_add(&g_ram, x->old_rev, x->new_rev, x->rev_len, 1);
        ram_pair_add_swapped(&g_ram, x->old_rev, x->new_rev, x->rev_len);
        /* Every binary/alternate-encoding vector.  The cached copies the
         * storage stack keeps below the disk FDO (NVMe identify frame, ATA
         * identify block, VPD pages, "eui.<hex>" text in the storage
         * descriptor) are exactly these runs, so the resident hook and the
         * cache sweep agree.  These runs are field-exact and at least six
         * bytes long, so they are matched without the token-boundary test:
         * NVMe Identify packs SN/MN/FR back to back (SN is padded with spaces
         * and is immediately followed by the model), and a boundary check on
         * the following byte rejected every Identify string, which is why the
         * cached controller identity survived the sweep. */
        {
            u32 nv = x->vec_count;
            if (nv > VEC_MAX) nv = VEC_MAX;
            for (v = 0; v < nv; ++v) {
                const VEC* q = &x->vec[v];
                if (q->len < RAM_MIN_LEN || q->len > VEC_BYTES) continue;
                ram_pair_add_x(&g_ram, q->oldb, q->newb, q->len, 0, 1);
                ram_pair_add_x(&g_ram, q->oldb, q->newb, q->len, 1, 1);
            }
        }
    }
    if (!g_ram.npairs) {
        r->stage = ST_DISK_RAM_NONE;
        return STATUS_INVALID_PARAMETER;
    }
    g_ram.gpu = gpu_pass;
    g_ram.acpi = acpi_pass;
    if (!gpu_pass && !acpi_pass) {
        /* The storage walkers only matter for the disk vectors; in the GPU
         * and ACPI passes they would spend time scanning unrelated disk
         * extensions before the pool table is reached. */
        ram_storage_stack(&g_ram);
        ram_spaceport(&g_ram);
    }
    ram_big_pool(&g_ram);
    r->hits = g_ram.hits;
    r->blocks = g_ram.target;
    r->physical = g_ram.bytes;
    r->length = g_ram.npairs;
    r->reserved = g_ram.ro_skip > 0xFFFFFFFFull
                      ? 0xFFFFFFFFu : (u32)g_ram.ro_skip;
    r->done = g_ram.ro_write > 0xFFFFFFFFull
                      ? 0xFFFFFFFFu : (u32)g_ram.ro_write;
    if (!g_ram.target) {
        r->stage = ST_DISK_RAM_NONE;
        return STATUS_NOT_FOUND;
    }
    r->stage = ST_DISK_RAM_OK;
    return STATUS_SUCCESS;
}

/* ---- G6: NVIDIA 16-byte GPU UUID inside nvlddmkm ------------------------ */
/* NVML builds "GPU-xxxxxxxx-...." from a 16-byte value that nvlddmkm keeps
 * for the adapter's lifetime.  There is no documented offset for it in any
 * shipping driver, so the value is *found by content*: the host reads it over
 * NVML, derives a replacement, and both forms (16 raw bytes and the ASCII
 * text, narrow and UTF-16) are searched for in the module image and in pool
 * memory.  Matches are written through a physical alias, so a read-only image
 * page is patched the same way as writable data. */
/* Write n bytes at va through a physical alias.  The span is split on page
 * boundaries because two adjacent virtual pages are not physically adjacent. */
static int va_patch(u64 va, const u8* nb, u32 n) {
    u32 done = 0;
    while (done < n) {
        u32 off = (u32)(va & 0xFFFu);
        u32 chunk = 0x1000u - off;
        u64 pa;
        void* mb = 0;
        u64 ml = 0;
        u8* m;
        u8 tmp[128];
        u32 got = 0;
        int mismatch;
        if (chunk > n - done) chunk = n - done;
        pa = MmGetPhysicalAddress((void*)(va + done));
        if (!pa) return 0;
        m = map_phys_span(pa, chunk, &mb, &ml);
        if (!m) return 0;
        copy(m, nb + done, chunk);
        __faststorefence();
        MmUnmapIoSpace(mb, ml);
        /* A loaded-image page is read-only through its own mapping, so the
         * physical alias is the only writable view and there is nothing to
         * verify against: the cached read can legitimately lag the uncached
         * store.  Pool pages stay on the verify path below. */
        if (va + done + chunk > RAM_IMAGE_BASE) {
            done += chunk;
            continue;
        }
        /* The physical alias is uncached while pool pages are cached: on this
         * platform the store can succeed yet stay invisible to the live view
         * the driver reads.  Verify through the VA and, when the bytes did not
         * appear, write the live page itself.  The verification copy goes
         * through MmCopyMemory, not a direct dereference: a pool range can be
         * freed between the scan and the store and a direct read there is a
         * bugcheck.  Image pages stay on the alias path; ram_force_write
         * refuses them by address. */
        if (chunk <= sizeof tmp) {
            got = ram_safe_read(tmp, va + done, chunk);
            mismatch = got != chunk ||
                       RtlCompareMemory(tmp, nb + done, chunk) != chunk;
        } else {
            mismatch = RtlCompareMemory((void*)(va + done), nb + done, chunk) !=
                       chunk;
        }
        if (mismatch) {
            int large = 0;
            int st = ram_write_state((u8*)(va + done), chunk, &large);
            if (st == RAM_W_OK) {
                copy((u8*)(va + done), nb + done, chunk);
            } else if (st == RAM_W_RO && !large &&
                       ram_force_write((u8*)(va + done), nb + done, chunk)) {
                /* live mapping updated through the writable MDL alias */
            } else {
                return 0;
            }
        }
        done += chunk;
    }
    return 1;
}

/* Count and replace every occurrence of pat[] with rep[] in [base, base+size).
 * The matcher never dereferences the live range: each page is copied into the
 * private snapshot with MmCopyMemory, so a buffer that is freed while the
 * pointer graph is being walked faults inside the copy helper instead of
 * bugchecking on a stale read.  Matches that straddle a page boundary are
 * caught with a short look-ahead read (a separate copy, so an unmapped next
 * page does not discard the bytes that did arrive).  A match is skipped after
 * the write so a replacement that happens to embed the pattern cannot loop. */
static u64 va_scan_patch(u64 base, u32 size, const u8* pat, const u8* rep,
                         u32 n) {
    u64 hits = 0;
    u32 off = 0;
    if (!n || n > 128u || size < n) return 0;
    while (off < size) {
        u32 page_off = off & 0xFFFu;
        u32 span = RAM_PAGE - page_off;
        u32 got, look = 0, have, pos;
        if (span > size - off) span = size - off;
        got = ram_safe_read(g_ram_page, base + off, span);
        if (!got) {
            off += span;
            continue;
        }
        have = got;
        if (got == span && n > 1 && off + span < size) {
            u32 want = n - 1;
            if (want > size - (off + span)) want = size - (off + span);
            look = ram_safe_read(g_ram_page + span, base + off + span, want);
            have = span + look;
        }
        for (pos = 0; pos + n <= have; ++pos) {
            if (g_ram_page[pos] != pat[0]) continue;
            if (RtlCompareMemory(g_ram_page + pos, pat, n) != n) continue;
            if (va_patch(base + off + pos, rep, n)) ++hits;
            pos += n - 1;
        }
        off += span;
    }
    return hits;
}

/* GUID-shaped byte order: the text form prints Data1/2/3 big-endian, while a
 * GUID struct stores those three fields little-endian.  nvlddmkm may keep
 * either, so both are patched. */
static void gpu_le16(const u8 in[16], u8 out[16]) {
    out[0] = in[3]; out[1] = in[2]; out[2] = in[1]; out[3] = in[0];
    out[4] = in[5]; out[5] = in[4];
    out[6] = in[7]; out[7] = in[6];
    copy(out + 8, in + 8, 8);
}

/* Patch every encoded form in one mapped region.  The image is read-only in
 * its own mapping, so va_scan_patch writes through a physical alias. */
static u64 gpu_patch_region(u64 base, u32 size, const GPU_HDR* h) {
    u64 hits = 0;
    u8 oldle[16], newle[16];
    u32 tl, i;
    if (!base || size < 16) return 0;
    if (h->enable && !eq(h->old16, h->new16, 16)) {
        hits += va_scan_patch(base, size, h->old16, h->new16, 16);
        gpu_le16(h->old16, oldle);
        gpu_le16(h->new16, newle);
        if (!eq(oldle, h->old16, 16))
            hits += va_scan_patch(base, size, oldle, newle, 16);
    }
    tl = h->txtlen;
    if (tl > 0 && tl < 48 && !eq(h->oldtxt, h->newtxt, tl)) {
        u8 oldn[48], newn[48], oldw[96], neww[96];
        for (i = 0; i < tl; ++i) {
            oldn[i] = (u8)h->oldtxt[i];
            newn[i] = (u8)h->newtxt[i];
            oldw[i * 2] = (u8)h->oldtxt[i];
            oldw[i * 2 + 1] = 0;
            neww[i * 2] = (u8)h->newtxt[i];
            neww[i * 2 + 1] = 0;
        }
        hits += va_scan_patch(base, size, oldn, newn, tl);
        hits += va_scan_patch(base, size, oldw, neww, tl * 2);
    }
    return hits;
}

/* The adapter object nvlddmkm keeps is not in the image: it is the device
 * extension and the buffers that extension points at.  Scanning those first
 * reaches the UUID on a cold boot, before the value has spread into the big
 * pool, and does not depend on the pool table order.  The extension is large
 * (the driver registers a six-figure extension size), so the walk covers the
 * whole window and follows pointers two levels down; a bounded visited list
 * keeps a cyclic object graph from multiplying the work. */
#define GPU_EXT_WINDOW  0x40000u
#define GPU_PTR_WINDOW  0x800u
#define GPU_BUF_WINDOW  0x8000u
#define GPU_FOLLOW_MAX  768u
#define GPU_SEEN_MAX    768u

typedef struct {
    const GPU_HDR* h;
    u64 hits;
    u64 seen[GPU_SEEN_MAX];
    u32 nseen;
    u32 followed;
} GPU_WALK;

static void gpu_walk(GPU_WALK* g, u64 addr, u32 size, u32 depth) {
    u32 i, follow;
    if (!addr || !size || depth > 2 || g->followed >= GPU_FOLLOW_MAX) return;
    for (i = 0; i < g->nseen; ++i)
        if (addr == g->seen[i]) return;
    if (g->nseen < GPU_SEEN_MAX) g->seen[g->nseen++] = addr;
    ram_trust_add(addr, size);
    g->hits += gpu_patch_region(addr, size, g->h);
    /* The extension holds its pointers across the whole window; below that
     * level only the head of each object is walked, which keeps the graph
     * bounded while still reaching the adapter/UUID objects. */
    follow = depth == 0 ? size : GPU_PTR_WINDOW;
    if (follow > size) follow = size;
    for (i = 0; i + 8 <= follow; ++i) {
        u64 q = 0;
        if (g->followed >= GPU_FOLLOW_MAX) break;
        if (ram_safe_read(&q, addr + i, 8) != 8) continue;
        if (!ram_kva(q) || (q & 7)) continue;
        if (q >= addr && q < addr + size) continue;
        ++g->followed;
        gpu_walk(g, q, GPU_BUF_WINDOW, depth + 1);
    }
}

static GPU_WALK g_gpu_walk;

static u64 gpu_scan_driver(void* drv, const GPU_HDR* h) {
    GPU_WALK* g = &g_gpu_walk;
    void* dev;
    u32 guard;
    if (!drv) return 0;
    zero(g, sizeof *g);
    g->h = h;
    ram_trust_add((u64)drv, 0x1000);
    g->hits += gpu_patch_region((u64)drv, 0x1000, h);
    dev = *(void**)((u8*)drv + DRV_DEVLIST);
    for (guard = 0; dev && guard < 16; ++guard) {
        void* ext = *(void**)((u8*)dev + DEV_EXT);
        ram_trust_add((u64)dev, 0x200);
        g->hits += gpu_patch_region((u64)dev, 0x200, h);
        if (ext) gpu_walk(g, (u64)ext, GPU_EXT_WINDOW, 0);
        dev = *(void**)((u8*)dev + 0x10);      /* DEVICE_OBJECT.NextDevice */
    }
    return g->hits;
}

static ntstatus do_gpu_uuid(const GPU_HDR* h, REP* r) {
    static const wchar nm[] = L"\\Driver\\nvlddmkm";
    void* drv;
    u64 base;
    u32 size;
    u64 hits = 0;
    int hook = 0, esc = 0;
    u32 mode = h->reserved[0];

    /* This op runs on its own request, after whatever sweep preceded it.  A
     * full trust table would silently make every pool write a skip, and stale
     * ranges from a past request must not authorise a store in this one. */
    g_trust_n = 0;
    /* reserved[0] selects the reply vectors: bit0 the NVAPI IRP dispatch,
     * bit1 the D3DKMTEscape hook.  A zero from an older host means both. */
    if (!mode) mode = 3;

    /* Arm the reply rewrites first.  The canonical UUID is not guaranteed to
     * sit in the image or in the pool copies this sweep can reach (a cold boot
     * leaves it behind the NVAPI control paths), so the reply rewrite is the
     * primary vector and the sweep is the persistence attempt.  nvidia-smi
     * reads the UUID through D3DKMTEscape, so the IRP hook alone is not
     * sufficient for the acceptance tool. */
    if (h->enable) {
        if ((mode & 1u) && install_nv_hook()) hook = 1;
        if ((mode & 2u) && nv_esc_install()) esc = 1;
        if (hook || esc) {
            g_nv_hdr = *h;
            g_nv_have = 1;
            g_nv_armed = 1;
        }
    } else {
        g_nv_armed = 0;
        g_nv_have = 0;
        nv_esc_remove();
    }

    drv = drv_lookup(nm);
    if (!drv) {
        if (hook || esc) {
            r->stage = ST_GPU_OK;
            r->reserved = (hook ? 1u : 0u) | (esc ? 2u : 0u);
            r->done = (u32)g_nv_done;
            return STATUS_SUCCESS;
        }
        r->stage = ST_GPU_NODRV;
        return STATUS_NOT_FOUND;
    }
    base = *(u64*)((u8*)drv + DRV_START);
    size = *(u32*)((u8*)drv + DRV_SIZE);
    if (!base || size < 0x1000 || size > 0x20000000u) {
        ObfDereferenceObject(drv);
        if (hook || esc) {
            r->stage = ST_GPU_OK;
            r->reserved = (hook ? 1u : 0u) | (esc ? 2u : 0u);
            r->done = (u32)g_nv_done;
            return STATUS_SUCCESS;
        }
        r->stage = ST_GPU_NONE;
        return STATUS_NOT_FOUND;
    }

    hits += gpu_patch_region(base, size, h);
    hits += gpu_scan_driver(drv, h);
    ObfDereferenceObject(drv);

    r->physical = base;
    r->length = size;
    r->hits = hits;
    r->reserved = (hook ? 1u : 0u) | (esc ? 2u : 0u);
    r->done = (u32)g_nv_done;
    r->stage = (hits || hook || esc) ? ST_GPU_OK : ST_GPU_NONE;
    return (hits || hook || esc) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

/* ---- TPM hook ---------------------------------------------------------- */
/* tbs.dll submits the caller's TPM2 command buffer verbatim through
 * IOCTL 0x22C014 (METHOD_BUFFERED) and receives the TPM2 response in the same
 * system buffer.  The hook rewrites two reply shapes:
 *
 *   0x17A TPM2_GetCapability - the TPML_TAGGED_TPM_PROPERTY list, so the
 *          manufacturer, vendor strings and firmware versions differ;
 *   0x173 TPM2_ReadPublic    - the endorsement key's public area, plus the
 *          Name/qualifiedName that are a hash of it;
 *   0x14E TPM2_NV_Read       - the EK certificate indices, answered as
 *          TPM_RC_HANDLE so no genuine cert contradicts the fake EK.
 *
 * Only the persistent EK handles are touched, so EAC's own loaded keys and the
 * platform quote key keep working. */

static void*    g_tpm_file;
static void*    g_tpm_dev;
static void*    g_tpm_orig;
static volatile long g_tpm_hooked;
static volatile long g_tpm_armed;
static u64      g_tpm_hits;
static TPM_HDR  g_tpm;

long _InterlockedCompareExchange(volatile long* dest, long exch, long comp);
long _InterlockedExchange(volatile long* dest, long value);
#pragma intrinsic(_InterlockedCompareExchange, _InterlockedExchange)

typedef struct { void* out; u32 cmd, handle, outmax, cap; } TPM_CTX;
static TPM_CTX g_tctx[8];
static volatile long g_tctx_busy[8];

static TPM_CTX* tctx_claim(void) {
    u32 i;
    for (i = 0; i < 8; ++i)
        if (_InterlockedCompareExchange(&g_tctx_busy[i], 1, 0) == 0)
            return &g_tctx[i];
    return 0;
}
static void tctx_release(TPM_CTX* c) {
    u32 i = (u32)(c - g_tctx);
    c->out = 0;
    _InterlockedExchange(&g_tctx_busy[i], 0);
}

static ntstatus tpm_control(void* dev, void* irp);

static int install_tpm_hook(void) {
    USTR name;
    static const wchar devname[] = L"\\??\\TPM";
    void* dev = 0;
    void* drv;
    void** slots;
    ntstatus st;
    if (g_tpm_hooked) return 1;
    name.Length = (u16)(wlen(devname) * 2);
    name.MaximumLength = name.Length;
    name.Buffer = (wchar*)devname;
    st = IoGetDeviceObjectPointer(&name, 0x80, &g_tpm_file, &dev);
    if (!NT_SUCCESS(st) || !dev) { g_tpm_file = 0; return 0; }
    drv = *(void**)((u8*)dev + DEV_DRVOBJ);
    if (!drv) { ObfDereferenceObject(g_tpm_file); g_tpm_file = 0; return 0; }
    slots = (void**)((u8*)drv + DRV_MAJOR);
    g_tpm_orig = slots[IRP_MJ_DEVICE_CONTROL];
    if (!g_tpm_orig) { ObfDereferenceObject(g_tpm_file); g_tpm_file = 0; return 0; }
    g_tpm_dev = dev;
    slots[IRP_MJ_DEVICE_CONTROL] = (void*)tpm_control;
    g_tpm_hooked = 1;
    return 1;
}

static void unhook_tpm(void) {
    g_tpm_armed = 0;
    if (g_tpm_hooked && g_tpm_dev) {
        void* drv = *(void**)((u8*)g_tpm_dev + DEV_DRVOBJ);
        if (drv) {
            void** slot = &((void**)((u8*)drv + DRV_MAJOR))[IRP_MJ_DEVICE_CONTROL];
            if (*slot == (void*)tpm_control) *slot = g_tpm_orig;
        }
    }
    if (g_tpm_file) ObfDereferenceObject(g_tpm_file);
    g_tpm_file = 0;
    g_tpm_dev = 0;
    g_tpm_orig = 0;
    g_tpm_hooked = 0;
}

static u16 be16(const u8* p) { return (u16)(((u16)p[0] << 8) | p[1]); }
static u32 be32(const u8* p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}
static void put_be32(u8* p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8);  p[3] = (u8)v;
}

/* ---- SHA-256 (Name = Hash(publicArea)) --------------------------------- */
typedef struct { u32 h[8]; u8 buf[64]; u32 n; u64 total; } SHA_CTX;
static const u32 K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static u32 ror32(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }
static void sha_block(SHA_CTX* c, const u8* p) {
    u32 w[64], i, a, b, d, e, f, g, hh, cc;
    for (i = 0; i < 16; ++i) w[i] = be32(p + i * 4);
    for (i = 16; i < 64; ++i) {
        u32 s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; hh = c->h[7];
    for (i = 0; i < 64; ++i) {
        u32 S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = hh + S1 + ch + K256[i] + w[i];
        u32 S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        u32 maj = (a & b) ^ (a & cc) ^ (b & cc);
        u32 t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += hh;
}
static void sha_update(SHA_CTX* c, const u8* p, u32 n) {
    c->total += n;
    while (n) {
        u32 take = 64 - c->n;
        if (take > n) take = n;
        copy(c->buf + c->n, p, take);
        c->n += take; p += take; n -= take;
        if (c->n == 64) { sha_block(c, c->buf); c->n = 0; }
    }
}
static void sha_final(SHA_CTX* c, u8 out[32]) {
    u64 bits = c->total * 8;
    u8 pad = 0x80, z = 0, lb[8];
    u32 i;
    sha_update(c, &pad, 1);
    while (c->n != 56) sha_update(c, &z, 1);
    for (i = 0; i < 8; ++i) lb[i] = (u8)(bits >> (56 - 8 * i));
    sha_update(c, lb, 8);
    for (i = 0; i < 8; ++i) put_be32(out + i * 4, c->h[i]);
}
static void sha256(const u8* p, u32 n, u8 out[32]) {
    SHA_CTX c;
    c.h[0] = 0x6a09e667u; c.h[1] = 0xbb67ae85u;
    c.h[2] = 0x3c6ef372u; c.h[3] = 0xa54ff53au;
    c.h[4] = 0x510e527fu; c.h[5] = 0x9b05688cu;
    c.h[6] = 0x1f83d9abu; c.h[7] = 0x5be0cd19u;
    c.n = 0; c.total = 0;
    sha_update(&c, p, n);
    sha_final(&c, out);
}

/* ---- response rewriting ------------------------------------------------ */
static u32 resp_off(const u8* buf, u32 outlen) {
    u32 k;
    if (!buf || outlen < 10) return 0xFFFFFFFFu;
    for (k = 0; k + 10 <= outlen && k <= 64; ++k) {
        if (buf[k] == 0x80 && (buf[k + 1] == 0x01 || buf[k + 1] == 0x02)) {
            u32 sz = be32(buf + k + 2);
            if (sz >= 10 && sz <= outlen - k) return k;
        }
    }
    return 0xFFFFFFFFu;
}

static u32 patch_caps(const TPM_HDR* t, u8* p, u32 left) {
    u32 count, i, n = 0;
    if (left < 5) return 0;
    ++p; --left;                        /* moreData */
    count = be32(p); p += 4; left -= 4;
    if (count > 64) return 0;
    for (i = 0; i < count && left >= 8; ++i, p += 8, left -= 8) {
        u32 prop = be32(p), v;
        switch (prop) {
        case 0x00000105u: v = t->manufacturer; break;
        case 0x00000106u: v = t->vendor1; break;
        case 0x00000107u: v = t->vendor2; break;
        case 0x00000108u: v = t->vendor3; break;
        case 0x00000109u: v = t->vendor4; break;
        case 0x0000010Bu: v = t->fw1; break;
        case 0x0000010Cu: v = t->fw2; break;
        default: continue;
        }
        /* zero means "leave this property exactly as the hardware reported
         * it", so a vector can rotate one field without touching the rest. */
        if (!v) continue;
        put_be32(p + 4, v);
        ++n;
    }
    return n;
}

static u32 patch_public(const TPM_HDR* t, u32 handle, u8* b, u32 avail) {
    u32 plen, pol, uo, navail, nlen;
    u8 dig[32], qd[32], tmp[36];
    u8* area;
    if (handle != 0x81010001u && handle != 0x81010002u && handle != 0x81010003u)
        return 0;
    if (avail < 4) return 0;
    plen = be16(b);
    if (plen < 10 || 2 + plen > avail) return 0;
    area = b + 2;
    if (be16(area) == 0x0001u && (t->ek_type & 1)) {
        pol = be16(area + 8);
        uo = 10 + pol + 16;              /* TPMS_RSA_PARMS is 16 bytes */
        if (uo + 258 > plen) return 0;
        if (be16(area + uo) != 256) return 0;
        copy(area + uo + 2, t->ek_modulus, 256);
    } else if (be16(area) == 0x0023u && (t->ek_type & 2)) {
        pol = be16(area + 8);
        uo = 10 + pol + 16;              /* TPMS_ECC_PARMS is 16 bytes */
        if (uo + 68 > plen) return 0;
        if (be16(area + uo) != 32 || be16(area + uo + 34) != 32) return 0;
        copy(area + uo + 2, t->ek_ecc_x, 32);
        copy(area + uo + 36, t->ek_ecc_y, 32);
    } else {
        return 0;
    }
    sha256(area, plen, dig);
    navail = avail - 2 - plen;
    if (navail < 2) return 1;
    {
        u8* nm = area + plen;
        nlen = be16(nm);
        if (nlen == 32 && navail >= 34) copy(nm + 2, dig, 32);
        {
            u8* qn = nm + 2 + nlen;
            u32 qavail = navail - 2 - nlen;
            if (qavail >= 2) {
                u32 qlen = be16(qn);
                if (qlen == 32 && qavail >= 34) {
                    put_be32(tmp, handle);
                    copy(tmp + 4, dig, 32);
                    sha256(tmp, 36, qd);
                    copy(qn + 2, qd, 32);
                }
            }
        }
    }
    return 1;
}

static u32 tpm_patch(const TPM_HDR* t, u32 cmd, u32 handle, u32 cap, u8* buf, u32 outlen) {
    u32 k = resp_off(buf, outlen);
    u8* base;
    u32 avail;
    if (k == 0xFFFFFFFFu) return 0;
    base = buf + k + 10;
    avail = be32(buf + k + 2) - 10;
    if (buf[k + 1] == 0x02) {            /* TPM_ST_SESSIONS: parameterSize */
        u32 psz;
        if (avail < 4) return 0;
        psz = be32(base);
        base += 4; avail -= 4;
        if (psz < avail) avail = psz;
    }
    if (cmd == 0x0000017Au && (t->flags & 1) && cap == 0x00000006u)
        return patch_caps(t, base, avail);
    if (cmd == 0x00000173u && (t->flags & 2)) return patch_public(t, handle, base, avail);
    /* TPM2_NV_Read of an endorsement-key certificate (RSA 0x01C00002, ECC
     * 0x01C0000A).  After ReadPublic is rewritten, letting the real vendor
     * certificate through would let a verifier compare its public key against
     * the fake EK and see an integrity violation.  A TPM with no EK
     * certificate provisioned is a legitimate state, so answer with
     * TPM_RC_HANDLE and a 10-byte error response instead of the certificate;
     * the verifier then has no contradictory artifact to compare. */
    if (cmd == 0x0000014Eu && (t->flags & 4) &&
        (handle == 0x01C00002u || handle == 0x01C0000Au)) {
        u8* r = buf + k;
        put_be32(r + 2, 10);        /* responseSize: header + rc only */
        put_be32(r + 6, 0x0000018Bu); /* TPM_RC_HANDLE                 */
        return 1;
    }
    return 0;
}

static int find_cmd(const u8* buf, u32 inlen, u32* out_off) {
    u32 off, limit = inlen;
    if (!buf || inlen < 10) return 0;
    if (limit > 64) limit = 64;
    for (off = 0; off + 10 <= limit; ++off) {
        u32 sz, cmd;
        if (buf[off] != 0x80) continue;
        if (buf[off + 1] != 0x01 && buf[off + 1] != 0x02) continue;
        sz = be32(buf + off + 2);
        if (sz < 10 || sz > inlen - off) continue;
        cmd = be32(buf + off + 6);
        if (cmd < 0x0000011Fu || cmd > 0x000002FFu) continue;
        *out_off = off;
        return 1;
    }
    return 0;
}

/* The reply is rewritten in the caller's buffer after the dispatch returns:
 * IOCTL_TPM_SUBMIT is METHOD_BUFFERED, TBS completes the request before
 * returning, and the IRP plus its system buffer are gone by then.  Reading or
 * writing through the IRP at this point is a use-after-free. */
static void tpm_apply(u32 cmd, u32 handle, u32 cap, u8* out, u32 outmax) {
    u32 outlen = outmax;
    if (outlen > 0x10000u) outlen = 0x10000u;
    if (!out || outlen < 10) return;
    if (tpm_patch(&g_tpm, cmd, handle, cap, out, outlen)) ++g_tpm_hits;
}

static ntstatus tpm_control(void* dev, void* irp) {
    u8* cur = *(u8**)((u8*)irp + IRP_CURSTK);
    void* orig = g_tpm_orig;
    TPM_CTX* ctx = 0;
    ntstatus st;
    if (!orig) return STATUS_UNSUCCESSFUL;
    if (cur && g_tpm_armed == 1) {
        u32 code = *(u32*)(cur + IOS_PARAMS + IOS_CTLCODE);
        if (code == IOCTL_TPM_SUBMIT) {
            u8* buf = *(u8**)((u8*)irp + IRP_SYSBUF);
            u32 inlen = *(u32*)(cur + IOS_PARAMS + IOS_INLEN);
            u32 outmax = *(u32*)(cur + IOS_PARAMS + IOS_OUTLEN);
            u8* out = *(u8**)((u8*)irp + IRP_USERBUF);
            u32 off;
            if (out && (u64)out >= 0x0000800000000000ull) out = 0;
            if (buf && out && find_cmd(buf, inlen, &off)) {
                u32 cmd = be32(buf + off + 6);
                u32 handle = 0, cap = 0;
                if (cmd == 0x00000173u && off + 14 <= inlen)
                    handle = be32(buf + off + 10);
                if (cmd == 0x0000014Eu && off + 14 <= inlen)
                    handle = be32(buf + off + 10);
                if (cmd == 0x0000017Au && off + 14 <= inlen)
                    cap = be32(buf + off + 10);
                ctx = tctx_claim();
                if (ctx) {
                    ctx->out = out;
                    ctx->cmd = cmd;
                    ctx->handle = handle;
                    ctx->outmax = outmax;
                    ctx->cap = cap;
                }
            }
        }
    }
    st = ((ntstatus(*)(void*, void*))orig)(dev, irp);
    /* TBS submits the command synchronously and the I/O manager has already
     * copied the reply into the caller's buffer; only that buffer is touched.
     * No completion routine is installed, so IRP ownership stays with TBS. */
    if (ctx) {
        if (st != (ntstatus)0x103 /* STATUS_PENDING */ &&
            NT_SUCCESS(st) && g_tpm_armed == 1)
            tpm_apply(ctx->cmd, ctx->handle, ctx->cap, (u8*)ctx->out, ctx->outmax);
        tctx_release(ctx);
    }
    return st;
}

static void write_reply(const REP* r) {
    volatile u8* rep = (volatile u8*)ch(OFF_REP);
    u32 i;
    if (!rep) return;
    /* Publish the diagnostic block first: it belongs to the operation that is
     * about to complete, and the host reads it only after the reply magic. */
    {
        u8* dg = (u8*)ch(0x88);
        if (dg) {
            if (!MmIsAddressValid(dg) ||
                !MmIsAddressValid(dg + sizeof g_diag - 1))
                dg = 0;
        }
        if (dg) copy(dg, &g_diag, sizeof g_diag);
    }
    /* Retract the previous reply first, so a caller waiting on a new sequence
     * cannot observe the old magic with half-written fields. */
    *(volatile u32*)rep = 0;
    _ReadWriteBarrier();
    for (i = 4; i < sizeof *r; ++i) rep[i] = ((const u8*)r)[i];
    _ReadWriteBarrier();
    *(volatile u32*)rep = r->magic;
}

/* ---- borrowed-driver retirement --------------------------------------- */
/* signeddrv.sys is a wrapper: its DriverEntry tail-calls IoCreateDriver(NULL,
 * ...), so the DRIVER_OBJECT that NtLoadDriver created has no DriverUnload and
 * NtUnloadDriver leaves the image mapped until the next boot.  The object that
 * owns the device (and the unload routine) is the one IoCreateDriver made.
 * Reach it through \Device\WinNotify, hand the service object the same unload
 * routine and device pointer, and let the I/O manager unload normally. */

static void noop_unload(void* driverObject) { (void)driverObject; }

static void* io_driver_type(void) {
    static void* cached;
    USTR n;
    wchar s[] = L"IoDriverObjectType";
    if (cached) return cached;
    n.Length = (u16)(wlen(s) * 2);
    n.MaximumLength = n.Length;
    n.Buffer = s;
    {
        void* p = MmGetSystemRoutineAddress(&n);
        if (p) cached = *(void**)p;
    }
    return cached;
}

/* The OBJECT_TYPE for driver objects.  IoDriverObjectType is a data export
 * and MmGetSystemRoutineAddress is only documented for routines, so the
 * pointer it yields is not trusted as the primary source: our own
 * DRIVER_OBJECT header carries the same type object and ObGetObjectType reads
 * it straight from the header the object manager checks against.  The data
 * export stays as a last resort. */
static void* driver_type(void) {
    void* t = g_driver_obj ? ObGetObjectType(g_driver_obj) : 0;
    return t ? t : io_driver_type();
}

static void reg_service_name(wchar* dst, const char* name, USTR* us) {
    u32 p = 0;
    put_ascii(dst, &p, "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\");
    put_ascii(dst, &p, name);
    dst[p] = 0;
    us->Length = (u16)(p * 2);
    us->MaximumLength = us->Length;
    us->Buffer = dst;
}

/* NtUnloadDriver returns success without unloading when the device still has
 * open handles or an attached filter.  Confirm that the \Driver\<name> entry
 * is gone; if it survives the grace period the vehicle is still resident. */
static ntstatus unload_verify(USTR* dn, void* type) {
    u32 i;
    for (i = 0; i < 10; ++i) {
        void* still = 0;
        ntstatus st = ObReferenceObjectByName(dn, 0x40 /* OBJ_CASE_INSENSITIVE */,
                                              0, 0, type, 0 /* KernelMode */,
                                              0, &still);
        if (!NT_SUCCESS(st)) {
            /* Only a missing name proves the object is gone.  Any other
             * failure (notably a type mismatch) means something still sits at
             * \Driver\<name>; report it instead of claiming success. */
            if (st == STATUS_OBJECT_NAME_NOT_FOUND) return STATUS_SUCCESS;
            return st;
        }
        ObfDereferenceObject(still);
        sleep_ms(20);
    }
    return STATUS_UNSUCCESSFUL;
}

static ntstatus unload_vehicle(u64 a, u64 b, u64* pprimary, u64* pcreated,
                               u64* pdev, u64* proutine) {
    char name[17];
    u8 raw[16];
    wchar dname[64], rname[192];
    USTR dn, rn;
    void *primary = 0, *dev = 0, *created = 0, *unload = 0, *file = 0;
    void* dref = 0;
    void* type;
    ntstatus st;
    u32 i;
    int busy = 0;

    if (pprimary) *pprimary = 0;
    if (pcreated) *pcreated = 0;
    if (pdev) *pdev = 0;
    if (proutine) *proutine = 0;

    copy(raw, &a, 8);
    copy(raw + 8, &b, 8);
    for (i = 0; i < 16 && raw[i]; ++i) name[i] = (char)raw[i];
    name[i] = 0;
    if (!i) return STATUS_INVALID_PARAMETER;

    {
        u32 p = 0;
        put_ascii(dname, &p, "\\Driver\\");
        put_ascii(dname, &p, name);
        dname[p] = 0;
        dn.Length = (u16)(p * 2);
        dn.MaximumLength = dn.Length;
        dn.Buffer = dname;
    }

    type = driver_type();
    if (!type) return STATUS_PROCEDURE_NOT_FOUND;
    st = ObReferenceObjectByName(&dn, 0x40 /* OBJ_CASE_INSENSITIVE */, 0, 0,
                                 type, 0 /* KernelMode */, 0, &primary);
    if (!NT_SUCCESS(st) || !primary)
        return NT_SUCCESS(st) ? STATUS_OBJECT_NAME_NOT_FOUND : st;
    if (pprimary) *pprimary = (u64)primary;

    unload = *(void**)((u8*)primary + DRV_UNLOAD);
    if (unload) {
        /* A normal driver object: the I/O manager already knows how to stop
         * it, no surgery needed.  DRVO_LEGACY_DRIVER is set because
         * NtUnloadDriver only unloads legacy drivers; a driver that created no
         * device on this object loses the flag at load time. */
        ntstatus ust;
        if (proutine) *proutine = (u64)unload;
        *(u32*)((u8*)primary + DRV_FLAGS) |= DRV_LEGACY;
        reg_service_name(rname, name, &rn);
        ust = ZwUnloadDriver(&rn);
        ObfDereferenceObject(primary);
        if (!NT_SUCCESS(ust)) return ust;
        return unload_verify(&dn, type);
    }

    /* IoCreateDriver wrapper.  The real object owns the vehicle's device and
     * its unload routine deletes the symbolic link and the device.  Open the
     * device through the I/O manager: IoGetDeviceObjectPointer hands back the
     * DEVICE_OBJECT itself, so the object type is the one in its header and no
     * name lookup with a separately resolved OBJECT_TYPE pointer is involved.
     * (The earlier data-export lookup is what returned STATUS_OBJECT_TYPE_
     * MISMATCH and left the vehicle resident.)  The returned file object holds
     * a reference on the device, so it is dropped before the unload. */
    {
        wchar devn[] = L"\\Device\\WinNotify";
        wchar linkn[] = L"\\??\\WinNotify";
        USTR un;
        un.Length = (u16)(wlen(devn) * 2);
        un.MaximumLength = un.Length;
        un.Buffer = devn;
        st = IoGetDeviceObjectPointer(&un, 0x80 /* FILE_READ_ATTRIBUTES */,
                                      &file, &dev);
        if (!NT_SUCCESS(st) || !dev) {
            /* The symbolic link is what user mode opens as \\.\WinNotify, so
             * it also reaches the device if the \Device name changed. */
            un.Length = (u16)(wlen(linkn) * 2);
            un.MaximumLength = un.Length;
            un.Buffer = linkn;
            st = IoGetDeviceObjectPointer(&un, 0x80 /* FILE_READ_ATTRIBUTES */,
                                          &file, &dev);
        }
        if (!NT_SUCCESS(st) || !dev) {
            ObfDereferenceObject(primary);
            return NT_SUCCESS(st) ? STATUS_OBJECT_NAME_NOT_FOUND : st;
        }
    }
    created = *(void**)((u8*)dev + DEV_DRVOBJ);
    if (pcreated) *pcreated = (u64)created;
    if (pdev) *pdev = (u64)dev;
    /* Pin the device object while the file object is dropped.  This raises the
     * object header's pointer count, not DEVICE_OBJECT.ReferenceCount, so the
     * I/O manager's busy precheck still sees an idle device. */
    (void)ObReferenceObjectByPointer(dev, 0, ObGetObjectType(dev), 0);
    dref = dev;
    /* The object that owns the device has to be a DRIVER_OBJECT itself before
     * its DriverUnload field can be read. */
    if (created && created != primary && ObGetObjectType(created) != type) {
        ObfDereferenceObject(file);
        ObfDereferenceObject(primary);
        ObfDereferenceObject(dref);
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (created && created != primary)
        unload = *(void**)((u8*)created + DRV_UNLOAD);
    if (unload) {
        u64 base = *(u64*)((u8*)primary + DRV_START);
        u32 size = *(u32*)((u8*)primary + DRV_SIZE);
        if (!base || !size || (u64)unload < base || (u64)unload >= base + size)
            unload = 0;
    }
    if (proutine) *proutine = (u64)unload;
    /* Drop the open before the busy check: IopUnloadDriver refuses to unload a
     * device whose ReferenceCount is non-zero, and our own file object would
     * keep it non-zero. */
    if (file) {
        ObfDereferenceObject(file);
        file = 0;
    }
    if (!unload) {
        /* No credible unload routine: remove the device and link here and use
         * a local no-op for the I/O manager's stop step. */
        wchar ln[] = L"\\DosDevices\\WinNotify";
        USTR lu;
        lu.Length = (u16)(wlen(ln) * 2);
        lu.MaximumLength = lu.Length;
        lu.Buffer = ln;
        (void)IoDeleteSymbolicLink(&lu);
        if (dev) {
            IoDeleteDevice(dev);
            dev = 0;
        }
        unload = (void*)&noop_unload;
    }
    /* NtUnloadDriver returns success and does nothing when the device is
     * still referenced (open handle or attached filter).  The loader closes
     * its own handle before this request; if the count is still non-zero,
     * asking the I/O manager can only succeed without unloading, so report
     * that state distinctly instead. */
    busy = dev && ((*(u32*)((u8*)dev + DEV_REFCNT) != 0) ||
                   (*(void**)((u8*)dev + DEV_ATTACHED) != 0));
    if (busy) {
        ObfDereferenceObject(primary);
        ObfDereferenceObject(dref);
        return STATUS_DEVICE_BUSY;
    }
    /* The unload routine deletes DRIVER_OBJECT.DeviceObject.  IoDeleteDevice
     * unlinks the device from the list of DEVICE_OBJECT.DriverObject (the
     * object IoCreateDriver built), so point that at the service object first:
     * otherwise the service object keeps a dangling device pointer when
     * IopDeleteDriver runs after the unload. */
    *(u32*)((u8*)primary + DRV_FLAGS) |= DRV_LEGACY;
    *(void**)((u8*)primary + DEV_DRVOBJ) = dev;
    *(void**)((u8*)primary + DRV_UNLOAD) = unload;
    if (dev) {
        void* olddrv = *(void**)((u8*)dev + DEV_DRVOBJ);
        /* IoCreateDevice gives the device a reference on the driver object it
         * points at.  Repointing the device at primary transfers that
         * reference: primary must gain one and the previous owner (created)
         * must lose one.  Without the transfer IopDeleteDevice later drops
         * DeviceObject->DriverObject once too often and bugchecks 0x18. */
        if (created && created != primary)
            *(void**)((u8*)created + DEV_DRVOBJ) = 0;
        if (olddrv != primary) {
            ObfReferenceObject(primary);
            *(void**)((u8*)dev + DEV_DRVOBJ) = primary;
            if (olddrv) ObfDereferenceObject(olddrv);
        }
        /* The file-object reference is gone; only the header pin (dref) keeps
         * the device alive, and that pin is not DEVICE_OBJECT.ReferenceCount,
         * so the I/O manager's busy precheck still sees an idle device. */
    }
    reg_service_name(rname, name, &rn);
    st = ZwUnloadDriver(&rn);
    if (NT_SUCCESS(st)) {
        /* Success is ambiguous: IopUnloadDriver returns it without doing
         * anything when the device is still referenced.  Confirm the name is
         * gone before calling the image retired. */
        ntstatus vst = unload_verify(&dn, type);
        ObfDereferenceObject(primary);
        ObfDereferenceObject(dref);
        if (NT_SUCCESS(vst)) return STATUS_SUCCESS;
        return STATUS_UNSUCCESSFUL;
    }

    /* The call was rejected before it touched the object (legacy flag,
     * registry/service lookup, or a previous partial unload).  Finish the job
     * the way IopUnloadDriver would: run the real unload routine, make the
     * object temporary and drop both references.  Driver-object deletion runs
     * IopDeleteDriver, which calls MmUnloadSystemImage for DriverSection. */
    if (!(*(u32*)((u8*)primary + DRV_FLAGS) & DRV_UNLOADING)) {
        if (unload != (void*)&noop_unload)
            ((void (*)(void*))unload)(primary);
    }
    /* The device belongs to the created object's list; IoDeleteDevice updated
     * that list, not this borrowed pointer.  Clear it so driver-object deletion
     * does not walk a freed device. */
    *(void**)((u8*)primary + DEV_DRVOBJ) = 0;
    ObMakeTemporaryObject(primary);
    /* IopUnloadDriver drops two references here: the one it took by name and
     * the one the load left on the object.  We hold the first; the second is
     * the load's.  Releasing both is what deletes the object and unmaps the
     * image. */
    ObfDereferenceObject(primary);
    ObfDereferenceObject(primary);
    ObfDereferenceObject(dref);
    return unload_verify(&dn, type);
}

/* ---- worker ------------------------------------------------------------ */
static int worker_step(void) {
    REQ q;
    REP r;
    u32 gen;
    if (g_stop) return 1;
    if (!g_view) {
        if (channel_open()) {
            volatile u32* g = (volatile u32*)ch(OFF_GEN);
            g_gen = *g + 1;
            *g = g_gen;
            g_idle = 0;
        } else {
            return 0;
        }
    }
    {
        volatile u32* g = (volatile u32*)ch(OFF_GEN);
        volatile u8* req = (volatile u8*)ch(OFF_REQ);
        if (!g || !req) return 0;
        gen = *g;
        if (gen && gen > g_gen) {
            /* A newer instance took over the channel.  Remove our hooks so
             * they do not keep rewriting I/O behind its back: returning 1
             * stops this instance permanently, and a leftover hook would
             * otherwise clobber the newer instance's rewrite on completion. */
            if (g_any_hooked) unhook_disk();
            if (g_tpm_hooked) unhook_tpm();
            if (efi_active()) efi_uninstall();
            if (g_acpi_hook.installed) acpi_hook_uninstall();
            return 1;
        }
        zero(&q, sizeof q);
        {
            u32 i;
            for (i = 0; i < sizeof q; ++i) ((u8*)&q)[i] = req[i];
        }
        /* The caller waits for its own reply before sending the next request,
         * so a repeated sequence is a fresh request, not a replay.  Filtering
         * on g_last_seq would silently drop the first request of a process
         * whose seeded sequence happened to match the previous one. */
        if (q.magic != req_magic() || !q.seq) {
            if (++g_idle >= IDLE_CLOSE_LOOPS) { channel_close(); g_idle = 0; }
            return 0;
        }
        g_last_seq = q.seq;
        /* Consume the request so the next timer tick does not re-run it while
         * the caller is still reading the reply.  It also means a new process
         * can reuse any sequence without being filtered as a duplicate. */
        *(volatile u32*)req = 0;
        g_idle = 0;
    }

    zero(&r, sizeof r);
    r.seq = q.seq;
    r.status = STATUS_SUCCESS;

    if (!caller_admin(q.pid)) {
        r.status = STATUS_ACCESS_DENIED;
        r.stage = ST_DISK_NOADM;
        goto reply;
    }

    if (q.op == OP_PING) {
        r.stage = ST_PING;
        r.hits = g_gen;
        r.reserved = PROTO;
    } else if (q.op == OP_SMBIOS) {
        u8* data = (u8*)ch(OFF_DATA);
        SMB_HDR h;
        PATCH* p;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        {
            u32 i;
            for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        }
        if (h.count > SMB_MAX_PATCH ||
            q.a < sizeof h + (u64)h.count * sizeof(PATCH)) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        p = g_patch_buf;
        zero(p, (u64)h.count * sizeof(PATCH));
        {
            u32 i;
            const volatile u8* src = data + sizeof h;
            for (i = 0; i < h.count * sizeof(PATCH); ++i) ((u8*)p)[i] = src[i];
        }
        r.status = do_smbios(&h, p, &r);
    } else if (q.op == OP_DISK) {
        u8* data = (u8*)ch(OFF_DATA);
        DISK_HDR h;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        {
            u32 i;
            for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        }
        if (h.count > 16 || q.a < sizeof h + (u64)h.count * sizeof(RULE)) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        if (h.enabled) {
            if (!install_disk_hook()) {
                r.status = STATUS_NOT_FOUND; r.stage = ST_DISK_NODRV;
                goto reply;
            }
            g_disk_armed = 0;
            zero(g_rules, sizeof g_rules);
            {
                u32 i;
                const volatile u8* src = data + sizeof h;
                for (i = 0; i < h.count * sizeof(RULE); ++i) ((u8*)g_rules)[i] = src[i];
            }
            g_rule_count = h.count;
            g_disk_armed = 1;
            g_dump_n = 0;
            g_dump_sticky = 0;
            zero(g_spcode, sizeof g_spcode);
            g_spcode_n = 0;
            r.stage = ST_DISK_OK;
            r.hits = g_disk_hits;
        } else {
            unhook_disk();
            g_dump_n = 0;
            g_dump_sticky = 0;
            r.stage = ST_DISK_OK;
            r.hits = g_disk_hits;
        }
    } else if (q.op == OP_DISK_RAM) {
        /* Same rules as OP_DISK, but no hook: rewrite the cached copies in
         * pool memory so the identity survives the park unload. */
        u8* data = (u8*)ch(OFF_DATA);
        DISK_HDR h;
        u32 i;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        if (!h.count || h.count > 16 ||
            q.a < sizeof h + (u64)h.count * sizeof(RULE)) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(g_ram_rules, sizeof g_ram_rules);
        for (i = 0; i < h.count * sizeof(RULE); ++i)
            ((u8*)g_ram_rules)[i] = data[sizeof h + i];
        r.status = do_disk_ram(g_ram_rules, h.count, &r);
    } else if (q.op == OP_TPM) {
        u8* data = (u8*)ch(OFF_DATA);
        TPM_HDR h;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        {
            u32 i;
            for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        }
        if (h.enabled) {
            if (!install_tpm_hook()) {
                r.status = STATUS_NOT_FOUND; r.stage = ST_TPM_NODRV;
                goto reply;
            }
            g_tpm_armed = 0;
            g_tpm = h;
            g_tpm_armed = 1;
            r.stage = ST_TPM_OK;
        } else {
            unhook_tpm();
            r.stage = ST_TPM_OK;
        }
        r.hits = g_tpm_hits;
    } else if (q.op == OP_EFI) {
        u8* data = (u8*)ch(OFF_DATA);
        EFI_HDR h;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        {
            u32 i;
            for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        }
        r.status = do_efi(&h, &r);
    } else if (q.op == OP_ACPI) {
        u8* data = (u8*)ch(OFF_DATA);
        ACPI_HDR h;
        ACPI_ENT ents[16];
        u32 i;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        if (!h.count || h.count > 16 ||
            q.a < sizeof h + (u64)h.count * sizeof(ACPI_ENT)) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(ents, sizeof ents);
        for (i = 0; i < h.count * sizeof(ACPI_ENT); ++i)
            ((u8*)ents)[i] = data[sizeof h + i];
        r.status = do_acpi(&h, ents, &r);
    } else if (q.op == OP_GPUUUID) {
        u8* data = (u8*)ch(OFF_DATA);
        GPU_HDR h;
        u32 i;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        r.status = do_gpu_uuid(&h, &r);
    } else if (q.op == OP_HV) {
        u8* data = (u8*)ch(OFF_DATA);
        SP_SVM_RESULT res;
        SP_SVM_CREDIT cred;
        int ok;
        if (!data) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&res, sizeof res);
        zero(&cred, sizeof cred);
        if (q.a0 == SP_HV_CREDIT) {
            /* The input block arrives in the data area and is overwritten by
             * the reply, so copy it out first.  It is shorter than the result
             * this op publishes, so the generic length check below does not
             * apply to it. */
            if (q.a < sizeof cred) {
                r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
                goto reply;
            }
            {
                u32 i;
                for (i = 0; i < sizeof cred; ++i)
                    ((u8*)&cred)[i] = data[i];
            }
            ok = svm_credit(&cred, &res);
        } else if (q.a && q.a < sizeof res) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        } else if (q.a0 == SP_HV_PROBE) ok = svm_probe(&res);
        else if (q.a0 == SP_HV_SELFTEST) ok = svm_selftest(&res);
        else if (q.a0 == SP_HV_START) ok = svm_start(&res);
        else if (q.a0 == SP_HV_STOP) ok = svm_stop(&res);
        else if (q.a0 == SP_HV_STATUS) ok = svm_status(&res);
        else if (q.a0 == SP_HV_TUNE) ok = svm_tune(q.a1, &res);
        else {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(data, sizeof res);
        {
            u32 i;
            for (i = 0; i < sizeof res; ++i) data[i] = ((u8*)&res)[i];
        }
        r.stage = res.stage;
        r.length = (u32)sizeof res;
        r.status = ok ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
    } else if (q.op == OP_STAT) {
        /* Diagnostics: how much of the disk path the hook actually sees.
         * length = every device control through the hook, physical = the
         * subset carrying IOCTL_STORAGE_QUERY_PROPERTY, blocks = strings
         * replaced, hits = (pending << 32) | ok,
         * reserved = disk_armed | tpm_armed << 1 | err << 8.
         * The captured reply blob is mirrored to the data area for 'dump'. */
        u8* dst = (u8*)ch(OFF_DATA + 0x800u);
        r.stage = ST_DISK_OK;
        r.hits = ((u64)g_disk_pend << 32) | (g_disk_ok & 0xFFFFFFFFu);
        r.blocks = g_disk_patch;
        r.physical = g_disk_query;
        r.length = (u32)g_disk_calls;
        r.reserved = (u32)g_disk_armed | ((u32)g_tpm_armed << 1) |
                     ((g_pdo_count & 0x3Fu) << 2) |
                     ((u32)g_disk_err << 8) |
                     (((u32)g_disk_plant & 0xFFFFu) << 16);
        r.done = (u32)g_disk_done;
        if (dst) {
            u32 dlen = dump_diag();
            u32 n = g_dump_n > dlen ? g_dump_n : dlen;
            if (n > 4096) n = 4096;
            *(u32*)dst = n;
            {
                u32 i;
                for (i = 0; i < n; ++i) dst[4 + i] = g_dump[i];
            }
        }
        {
            u8* nd = (u8*)ch(OFF_DATA + OFF_NVSTAT);
            if (nd) nv_stat_copy(nd, 0x8000u);
        }
    } else if (q.op == OP_UNLOAD) {
        /* Retire the borrowed vehicle on behalf of user mode.  Signeddrv is an
         * IoCreateDriver wrapper, so its service object has no DriverUnload and
         * NtUnloadDriver alone leaves both the image and the staged file
         * resident.  unload_vehicle() patches the object and invokes the real
         * unload routine. */
        u64 primary = 0, created = 0, dev = 0, routine = 0;
        ntstatus st = unload_vehicle(q.a, q.b, &primary, &created, &dev,
                                     &routine);
        r.hits = primary;
        r.blocks = created;
        r.physical = dev;
        r.status = st;
        if (NT_SUCCESS(st)) {
            r.stage = ST_UNLOAD_OK;
        } else if (st == STATUS_OBJECT_NAME_NOT_FOUND) {
            r.stage = ST_UNLOAD_NODRV;
        } else if (st == STATUS_DEVICE_BUSY) {
            r.stage = ST_UNLOAD_BUSY;
        } else if (st == STATUS_UNSUCCESSFUL) {
            /* The call returned but \Driver\<name> survived the grace
             * period: the image is still mapped. */
            r.stage = ST_UNLOAD_STUCK;
        } else {
            r.stage = ST_UNLOAD_FAIL;
        }
    } else if (q.op == OP_STOP) {
        unhook_disk();
        unhook_tpm();
        if (efi_active()) efi_uninstall();
        if (g_acpi_hook.installed) acpi_hook_uninstall();
        r.stage = 0x51;
        r.magic = rep_magic();
        write_reply(&r);
        return 1;
    } else {
        r.status = STATUS_INVALID_PARAMETER;
        r.stage = ST_BAD;
    }

reply:
    r.magic = rep_magic();
    write_reply(&r);
    return 0;
}

static void arm_timer(long ms) {
    KeSetTimer(g_timer, (u64)(-10000LL * (long long)ms), g_dpc);
}
static void timer_dpc(void* dpc, void* ctx, void* a1, void* a2) {
    (void)dpc; (void)ctx; (void)a1; (void)a2;
    if (g_stop) return;
    g_queued = 1;
    ExQueueWorkItem(&g_work, 1);
}
/* Hide only the object-directory entry.
 *
 * The previous implementation also unlinked InLoadOrderLinks from
 * PsLoadedModuleList, blanked the KLDR name strings, zeroed
 * DriverObject->DriverStart/DriverSize and zeroed the mapped PE header.  On
 * Windows 11 26100/26300 PatchGuard validates that list and bugchecks 0x109
 * with parameter 4 = 0x19 ("loaded module list modification") within seconds,
 * which is exactly the crash seen after every load.  The module list and the
 * image are therefore left untouched; ObMakeTemporaryObject only removes the
 * \Driver\<name> object-directory entry, which is not a PatchGuard-checked
 * structure, so the image stays resident without tripping KPP.
 *
 * The image is still not unloadable (the service key is deleted), which is
 * intended: it serves until the next boot and then disappears. */
static void hide_self(void) {
    void* drv = g_driver_obj;
    if (g_park) return;                 /* park: stay unloadable by name */
    if (g_hidden || !drv) return;
    g_hidden = 1;
    ObMakeTemporaryObject(drv);
}

/* OBJECT_HEADER.PointerCount sits in front of every object body.  The header
 * size has been 0x30 on x64 for years, and even if a build moves it the read
 * stays inside the allocation, so this is a safe diagnostic: the unload
 * routine records it to show whether extra references kept the object (and
 * therefore the image) alive after the I/O manager dropped its two. */
static u32 obj_refs(void* object) {
    return *(volatile u32*)((u8*)object - 0x30);
}

/* The I/O manager clears DRVO_LEGACY_DRIVER right after DriverEntry returns when
 * the driver created no device object, which is exactly what happens here: the
 * image only patches other drivers' objects.  NtUnloadDriver then refuses the
 * parked image, so the flag is put back from the first worker tick - that runs
 * after the post-DriverEntry bookkeeping.  The values seen before the restore,
 * together with the device list, the image section pointer, the unload pointer
 * and the object's reference count, are left in the service key so a failed
 * `park` can say what the kernel actually looked like. */
static void note_driver_state(void) {
    void* drv = g_driver_obj;
    u32 f;
    if (!drv) return;
    f = *(u32*)((u8*)drv + DRV_FLAGS);
    if (!g_mark_tick) {
        g_mark_tick = 1;
        mark_dword(L"MarkTick", f);
        mark_qword(L"MarkDev", *(u64*)((u8*)drv + DRV_DEVLIST));
        mark_qword(L"MarkSection", *(u64*)((u8*)drv + DRV_SECTION));
        mark_qword(L"MarkUnload", *(u64*)((u8*)drv + DRV_UNLOAD));
        mark_dword(L"MarkRefs", obj_refs(drv));
    }
    if (!(f & DRV_LEGACY))
        *(u32*)((u8*)drv + DRV_FLAGS) = f | DRV_LEGACY;
}

static void work_routine(void* param) {
    (void)param;
    g_queued = 0;
    if (g_stop) return;
    g_in_work = 1;
    note_driver_state();
    hide_self();
    if (worker_step()) {
        g_stop = 1;
        channel_close();
        g_in_work = 0;
        return;
    }
    if (g_stop) { g_in_work = 0; return; }
    arm_timer(g_view ? 10 : 50);
    g_in_work = 0;
}
static void driver_unload(void* driverObject) {
    long long pause;
    int i;
    if (driverObject) {
        mark_dword(L"MarkRan", *(u32*)((u8*)driverObject + DRV_FLAGS));
        mark_qword(L"MarkRanDev", *(u64*)((u8*)driverObject + DRV_DEVLIST));
        mark_qword(L"MarkRanSection",
                   *(u64*)((u8*)driverObject + DRV_SECTION));
        mark_dword(L"MarkRanRefs", obj_refs(driverObject));
    }
    g_stop = 1;
    for (i = 0; i < 100 && g_in_work; ++i) {
        pause = -10000LL;
        KeDelayExecutionThread(0, 0, &pause);
    }
    /* A virtualized processor executes its own stack and our handler from the
     * contiguous block; that block is freed by svm_stop.  If any processor
     * refuses to devirtualize, never return into unloaded driver code. */
    {
        SP_SVM_RESULT hv;
        zero(&hv, sizeof hv);
        svm_stop(&hv);
        if (hv.cpu_mask != 0 || hv.stage == SP_SVM_ST_STOPFAIL) {
            KeBugCheckEx(0x109, 0x53544F50u /* 'STOP' */, hv.cpu_mask,
                         hv.stage, 0);
        }
    }
    KeCancelTimer(g_timer);
    KeFlushQueuedDpcs();
    for (i = 0; i < 100 && g_queued; ++i) {
        pause = -10000LL;
        KeDelayExecutionThread(0, 0, &pause);
    }
    g_unloading = 1;
    unhook_disk();
    if (g_tpm_hooked) {
        unhook_tpm();
    }
    if (efi_active()) {
        efi_uninstall();
    }
    if (g_acpi_hook.installed) {
        acpi_hook_uninstall();
    }
    channel_close();
    mark_dword(L"MarkDone", 1);
}

ntstatus DriverEntry(void* driverObject, void* registryPath) {
    wchar park_name[] = { 'P', 'a', 'r', 'k', 0 };
    wchar chan_name[] = { 'C', 'h', 'a', 'n', 0 };
    if (_sp_reloc_anchor == 0) return STATUS_UNSUCCESSFUL;
    g_stop = 0; g_in_work = 0; g_queued = 0;
    g_view = 0; g_handle = 0; g_gen = 0; g_last_seq = 0; g_idle = 0;
    g_driver_obj = driverObject;
    g_hidden = 0;
    g_park = 0;
    g_chan[0] = 0;
    g_mark_tick = 0;
    g_svc.Buffer = 0; g_svc.Length = 0; g_svc.MaximumLength = 0;
    if (registryPath) {
        USTR* rp = (USTR*)registryPath;
        u32 i, n = (u32)(rp->Length / sizeof(wchar));
        if (n > sizeof g_svc_path / sizeof g_svc_path[0] - 1)
            n = (u32)(sizeof g_svc_path / sizeof g_svc_path[0] - 1);
        for (i = 0; i < n; ++i) g_svc_path[i] = rp->Buffer[i];
        g_svc_path[n] = 0;
        g_svc.Length = (u16)(n * 2);
        g_svc.MaximumLength = g_svc.Length;
        g_svc.Buffer = g_svc_path;
        g_park = (int)read_service_dword(&g_svc, park_name, 0);
        (void)read_service_ascii(&g_svc, chan_name, g_chan, sizeof g_chan);
    }
    g_disk_hooked = 0; g_any_hooked = 0; g_disk_armed = 0; g_rule_count = 0;
    g_dhook_count = 0; zero(g_dhooks, sizeof g_dhooks); g_disk_hits = 0;
    g_disk_drv = 0;
    zero(g_rules, sizeof g_rules);
    g_tpm_hooked = 0; g_tpm_armed = 0; g_tpm_hits = 0;
    g_tpm_file = 0; g_tpm_dev = 0; g_tpm_orig = 0;
    zero(&g_tpm, sizeof g_tpm);
    zero(&g_efi, sizeof g_efi);
    {
        u32 i;
        for (i = 0; i < 8; ++i) { g_tctx_busy[i] = 0; g_tctx[i].out = 0; }
    }
    if (driverObject) {
        *(void**)((u8*)driverObject + DRV_UNLOAD) = (void*)driver_unload;
        /* NtUnloadDriver only accepts a legacy driver.  Our image creates no
         * DEVICE_OBJECT on this object, so make the flag explicit instead of
         * depending on which build-time branch the I/O manager took.  Park
         * mode needs NtUnloadDriver to resolve this object through its service
         * key; without the flag the call is refused and the image stays.  The
         * loader clears it again once DriverEntry returns, so note_driver_state
         * restores it from the first worker tick. */
        *(u32*)((u8*)driverObject + DRV_FLAGS) |= DRV_LEGACY;
        if (g_svc.Buffer)
            mark_dword(L"MarkEntry",
                       *(u32*)((u8*)driverObject + DRV_FLAGS));
    }

    zero(&g_work, sizeof g_work);
    g_work.WorkerRoutine = work_routine;
    g_work.Parameter = 0;
    zero(g_timer, sizeof g_timer);
    zero(g_dpc, sizeof g_dpc);
    /* Revert detour jumps a previous instance could not remove.  This runs
     * before any new hook is installed and only touches a jump whose
     * trampoline still matches this driver's exact shape. */
    g_stale_fixed = stale_unhook_all();
    if (g_stale_fixed && g_svc.Buffer)
        mark_qword(L"MarkStale", (u64)g_stale_fixed);
    KeInitializeTimer(g_timer);
    KeInitializeDpc(g_dpc, (void*)timer_dpc, 0);
    arm_timer(200);
    return STATUS_SUCCESS;
}

