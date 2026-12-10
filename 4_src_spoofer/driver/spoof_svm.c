/* spoof_svm.c - AMD SVM capability probe and sandbox self-test.
 *
 * B1 scope: prove the primitives on the target without virtualizing Windows.
 *   probe    - CPUID Fn8000_0001.ECX[SVM], Fn8000_000A.EDX[NPT], VM_CR.SVMDIS/
 *              LOCK, EFER.SVME; no writes, no VMRUN.
 *   selftest - allocate one physically contiguous block, build a 32-bit
 *              no-paging guest (mov eax,0x12345678; cpuid; hlt), enable
 *              EFER.SVME, VMRUN it, emulate CPUID, stop on HLT, disable SVM
 *              and return to the worker thread.  Every write is read back.
 *
 * The guest never touches memory except its own code page.  All exceptions,
 * I/O ports, MSRs and SVM instructions are intercepted, so an unexpected
 * instruction stops the sandbox instead of changing host state.  The exit loop
 * is hard-capped; a broken NRIP cannot spin a CPU with GIF=0.
 *
 * Ordering matters and follows SimpleSvm/KVM:
 *   - interrupts are masked before EFER.SVME is written, because EFER and
 *     VM_HSAVE_PA are per-CPU and the worker thread can otherwise be
 *     preempted and resumed on a CPU where SVM was never enabled;
 *   - VMSAVE(host) runs after EFER.SVME is set, because VMLOAD(host) in the
 *     exit handler must restore the host hidden state of the same run;
 *   - the assembly loop enters with GIF=1 and leaves through STGI plus a
 *     WRMSR that clears SVME; interrupts stay masked until the caller calls
 *     svm_sti().  VMEXIT itself clears GIF.
 *
 * The full per-CPU Windows virtualization (B2) reuses these primitives.
 */
#include "spoof_svm.h"
#include <stddef.h>

/* Host time-stamp counter: the live handler charges the guest clock only for
 * the time the processor spent outside guest mode. */
u64 __rdtsc(void);
#pragma intrinsic(__rdtsc)

/* The assembly loop and the hardware see the layout below by fixed offset.
 * Catch a typo or a packing change at build time instead of on the target. */
#define SP_ASSERT(name, cond) typedef char sp_assert_##name[(cond) ? 1 : -1]
SP_ASSERT(vmcb_control_size, sizeof(SVM_VMCB_CONTROL) == 0x400);
SP_ASSERT(vmcb_state_size, sizeof(SVM_VMCB_STATE) == 0x298);
SP_ASSERT(vmcb_size, sizeof(SVM_VMCB) == 0x1000);
SP_ASSERT(ctx_size, sizeof(SVM_CTX) == 0x1A8);
SP_ASSERT(ctx_regs, offsetof(SVM_CTX, regs) == 0x098);
SP_ASSERT(ctx_next_rip, offsetof(SVM_CTX, next_rip) == 0x110);
SP_ASSERT(ctx_host_rsp, offsetof(SVM_CTX, host_rsp) == 0x130);
SP_ASSERT(ctx_guest_rflags, offsetof(SVM_CTX, guest_rflags) == 0x160);
SP_ASSERT(ctx_tsc_exit, offsetof(SVM_CTX, tsc_exit) == 0x178);
SP_ASSERT(ctx_tsc_out, offsetof(SVM_CTX, tsc_out) == 0x180);
SP_ASSERT(ctx_tsc_accum, offsetof(SVM_CTX, tsc_accum) == 0x188);
SP_ASSERT(ctx_tsc_credit, offsetof(SVM_CTX, tsc_credit) == 0x190);
SP_ASSERT(ctx_tsc_outprev, offsetof(SVM_CTX, tsc_out_prev) == 0x198);
SP_ASSERT(ctx_tsc_spanmin, offsetof(SVM_CTX, tsc_spanmin) == 0x1A0);
SP_ASSERT(context_segcs, offsetof(SVM_CONTEXT, SegCs) == 0x38);
SP_ASSERT(context_eflags, offsetof(SVM_CONTEXT, EFlags) == 0x44);
SP_ASSERT(context_rax, offsetof(SVM_CONTEXT, Rax) == 0x78);
SP_ASSERT(context_rsp, offsetof(SVM_CONTEXT, Rsp) == 0x98);
SP_ASSERT(context_rip, offsetof(SVM_CONTEXT, Rip) == 0xF8);
SP_ASSERT(context_size, sizeof(SVM_CONTEXT) == 0x4D0);
SP_ASSERT(ctl_iopm, offsetof(SVM_VMCB_CONTROL, iopm_base_pa) == 0x040);
SP_ASSERT(ctl_msrpm, offsetof(SVM_VMCB_CONTROL, msrpm_base_pa) == 0x048);
SP_ASSERT(ctl_asid, offsetof(SVM_VMCB_CONTROL, guest_asid) == 0x058);
SP_ASSERT(ctl_exit_code, offsetof(SVM_VMCB_CONTROL, exit_code) == 0x070);
SP_ASSERT(ctl_np, offsetof(SVM_VMCB_CONTROL, np_enable) == 0x090);
SP_ASSERT(ctl_n_cr3, offsetof(SVM_VMCB_CONTROL, n_cr3) == 0x0B0);
SP_ASSERT(ctl_n_rip, offsetof(SVM_VMCB_CONTROL, n_rip) == 0x0C8);
SP_ASSERT(st_efer, offsetof(SVM_VMCB_STATE, efer) == 0x0D0);
SP_ASSERT(st_cr4, offsetof(SVM_VMCB_STATE, cr4) == 0x148);
SP_ASSERT(st_cr3, offsetof(SVM_VMCB_STATE, cr3) == 0x150);
SP_ASSERT(st_cr0, offsetof(SVM_VMCB_STATE, cr0) == 0x158);
SP_ASSERT(st_rflags, offsetof(SVM_VMCB_STATE, rflags) == 0x170);
SP_ASSERT(st_rip, offsetof(SVM_VMCB_STATE, rip) == 0x178);
SP_ASSERT(st_rsp, offsetof(SVM_VMCB_STATE, rsp) == 0x1D8);
SP_ASSERT(st_rax, offsetof(SVM_VMCB_STATE, rax) == 0x1F8);
SP_ASSERT(st_gpat, offsetof(SVM_VMCB_STATE, g_pat) == 0x268);

/* ---- kernel imports ---------------------------------------------------- */
typedef struct { u32 LowPart; long HighPart; } SVM_PA;
typedef struct { u16 group; u8 number; u8 reserved; } SVM_PROC_NUM;
/* GROUP_AFFINITY: 8-byte mask, 16-bit group, 3 reserved words.  The old
 * affinity is kept as a struct so the revert never depends on whether the
 * previous mask happened to be representable as a non-zero scalar. */
typedef struct { u64 mask; u16 group; u16 reserved[3]; } SVM_GAFF;

__declspec(dllimport) void* MmAllocateContiguousMemorySpecifyCache(
    u64 bytes, SVM_PA lowest, SVM_PA highest, SVM_PA boundary, u32 cache);
__declspec(dllimport) void MmFreeContiguousMemory(void* base);
__declspec(dllimport) u64  MmGetPhysicalAddress(void* va);
__declspec(dllimport) u8   KeGetCurrentIrql(void);

/* Threading, events, pool and affinity.  Declared here because this file is a
 * standalone translation unit with hand-rolled NT declarations. */
__declspec(dllimport) void* ExAllocatePoolWithTag(u32 type, u64 size, u32 tag);
__declspec(dllimport) void  ExFreePool(void* p);
__declspec(dllimport) long  PsCreateSystemThread(void** handle, u32 access,
                                                 void* objattr, void* process,
                                                 void* client, void* start,
                                                 void* context);
__declspec(dllimport) long  PsTerminateSystemThread(long status);
__declspec(dllimport) void  KeInitializeEvent(void* event, u32 type, u8 state);
__declspec(dllimport) long  KeSetEvent(void* event, long increment, u8 wait);
__declspec(dllimport) long  KeWaitForSingleObject(void* object, u32 reason,
                                                  u8 mode, u8 alertable,
                                                  void* timeout);
__declspec(dllimport) long  ZwClose(void* handle);
__declspec(dllimport) u64   KeQueryActiveProcessors(void);
__declspec(dllimport) u32   KeQueryActiveProcessorCountEx(u16 group);
__declspec(dllimport) void  KeGetCurrentProcessorNumberEx(SVM_PROC_NUM* out);
__declspec(dllimport) long  KeGetProcessorNumberFromIndex(u32 index,
                                                          SVM_PROC_NUM* out);
__declspec(dllimport) void  KeSetSystemGroupAffinityThread(SVM_GAFF* aff,
                                                           SVM_GAFF* old);
__declspec(dllimport) void  KeRevertToUserGroupAffinityThread(SVM_GAFF* old);
__declspec(dllimport) long  KeDelayExecutionThread(u8 mode, u8 alertable,
                                                   void* interval);
__declspec(dllimport) void  RtlCaptureContext(void* context);
__declspec(dllimport) void  KeBugCheckEx(u64 code, u64 p1, u64 p2, u64 p3,
                                         u64 p4);

#define SVM_CPU_FROM_CTX(p) \
    ((SVM_CPU*)((u8*)(p) - offsetof(SVM_CPU, ctx)))
#define SVM_POOL_TAG 0x53534D56u        /* 'VMSS' */

/* KEVENT is opaque here; the object is only ever touched by the routines
 * above.  The real structure is 0x18 bytes on x64; round up. */
#define SVM_EVENT_NOTIFICATION 0u
#define SVM_EVENT_SYNCHRONIZE  1u
#define SVM_WAIT_ANY           0u
#define SVM_KERNEL_MODE        0u
#define SVM_THREAD_ALL_ACCESS  0x001FFFFFu
#define SVM_TIMEOUT_5S         (-50000000ll)

/* ---- contiguous block layout ------------------------------------------- */
#define SVM_BLOCK_BYTES   0xA000u
#define SVM_GUEST_VMCB    0x0000u
#define SVM_HOST_VMCB     0x1000u
#define SVM_HOST_SAVE     0x2000u
#define SVM_CODE          0x3000u
#define SVM_STACK         0x4000u
#define SVM_MSRPM         0x5000u   /* 2 pages, all bits 1 = intercept  */
#define SVM_IOPM          0x7000u   /* 3 pages, all bits 1 = intercept  */

#define SVM_CPUID_MAGIC   0x12345678u
#define SVM_EXIT_CAP      64u       /* hard stop for a broken exit loop   */
#define SVM_CPUID_CAP     8u        /* hard stop for a broken NRIP        */

/* Debug traps the live handler must re-create for instructions it emulates.
 * #DB = vector 1, type 3 (hardware exception), valid bit, error code absent. */
#define SVM_EVENT_INJ_DB   0x80000301ull
#define SVM_RFLAGS_TF      (1ull << 8)
#define SVM_DR6_BS         (1ull << 14)   /* single-step                   */
#define SVM_DR6_BT         (1ull << 15)   /* branch-trap (BTF)             */
#define SVM_DEBUGCTL_BTF   (1ull << 1)

/* ---- live per-CPU block ------------------------------------------------ */
/* One physically contiguous allocation holds every processor's VMCB pages
 * and host stack, then the shared MSR permissions map (8 KB aligned) and the
 * I/O permission map.  Stride is 0x6000: guest VMCB, host VMCB, HSAVE page,
 * 12 KB host stack (top at +0x6000). */
#define SVM_LIVE_STRIDE   0x6000u
#define SVM_L_GVMCB       0x0000u
#define SVM_L_HVMCB       0x1000u
#define SVM_L_HSAVE       0x2000u
#define SVM_L_STACK       0x3000u   /* 0x3000..0x5FFF, top = stride       */
#define SVM_L_MSRPM_SIZE  0x2000u
#define SVM_L_IOPM_SIZE   0x3000u
#define SVM_LIVE_SLACK    0x1000u   /* physical 8K alignment for the MSRPM */

#pragma pack(push, 1)
typedef struct { u16 limit; u64 base; } SVM_DTR;  /* sgdt/sidt 10-byte result */
#pragma pack(pop)

/* Aggregate state for the live virtualization.  The driver serves one OP_HV
 * request at a time, so a single global is sufficient. */
static struct {
    u32 active;
    u64 cpus;
    u64 mask;
    void* block;
    u64 block_pa;
    u64 msrpm_pa;
    u64 iopm_pa;
    SVM_CPU* cpu;
    u32 cpu_cap;
    u32 nrips;                      /* NextRIP is usable on this machine   */
    u64 tsc_credit;                 /* extra cycles hidden per #VMEXIT     */
    /* Host capabilities captured at launch.  Once the guest runs, CPUID is
     * masked and VM_CR/EFER reads are emulated, so probing from inside the
     * guest no longer yields the host truth: status/probe/tune must report
     * what was measured before the first VMRUN. */
    u32 cap_flags;
    u64 cap_feats;
    u64 cap_vmcr;
    u64 cap_efer;
} g_hv;

/* Survives g_hv zeroing so a calibrated credit is kept across start cycles.
 * Default is deliberately below the Zen SVM round trip: undershooting leaves a
 * few visible cycles, overshooting makes the guest clock step backwards across
 * an exit (negative RDTSC deltas), which is far worse than a small residual. */
static u64 g_tsc_credit = 1000ull;

/* Continuous stealth tuning.  A one-shot calibration at launch cannot stay
 * correct: the VMRUN/VMEXIT round trip measured in TSC ticks moves with the
 * core clock (a cycle costs ~1.0 TSC tick at the base clock and ~0.74 at
 * boost), so a credit that is exact right after the launch is off by hundreds
 * of ticks once the frequency moves.  A PASSIVE system thread verifies the
 * credit on every processor with real CPUID exits several times a second,
 * comparing the price it reads in guest mode with the native cost the exit
 * handler times on the same core.  The events are plain notification objects;
 * the thread signals g_cal_done on the way out so svm_stop never frees the
 * per-CPU block under a live calibrator. */
static void* g_cal_handle;
static SVM_EVENT g_cal_stop;
static SVM_EVENT g_cal_done;
static volatile long g_cal_quit;
static volatile long g_cal_sweeps;
static volatile long g_cal_tick;
static u32 g_cal_auto;              /* thread created, sweeps enabled      */


/* Live-shape probe results (filled by svm_shape_run, published by
 * svm_selftest).  Declared here because the selftest runs before the probe's
 * own definition. */
#define SVM_SHAPE_MAX 10

static struct {
    u32 n;                          /* variants attempted                   */
    u32 ok;                         /* bit i: variant i launched            */
    u32 res[SVM_SHAPE_MAX];         /* 0 ok, 1 invalid, 2 no HLT, 3 no SVME */
    u64 exits[SVM_SHAPE_MAX];
    u64 last[SVM_SHAPE_MAX];
} g_shape;


static void svm_zero(void* p, u64 n) {
    volatile u8* q = (volatile u8*)p;
    while (n--) *q++ = 0;
}

static void svm_fill(void* p, u64 n, u8 v) {
    volatile u8* q = (volatile u8*)p;
    while (n--) *q++ = v;
}

/* ---- capability probe --------------------------------------------------- */
static u32 svm_caps(u32* flags_out, u64* feats_out, u64* vmcr_out,
                    u64* efer_out) {
    u32 regs[4];
    u32 max_leaf, f = 0;
    u64 feats = 0, vmcr = 0, efer;

    svm_cpuid(0x80000000u, 0, regs);
    max_leaf = regs[0];
    if (max_leaf < 0x80000001u) return SP_SVM_ST_NOSVM;

    svm_cpuid(0x80000001u, 0, regs);
    if (!(regs[2] & (1u << 2))) return SP_SVM_ST_NOSVM;   /* ECX[SVM] */
    f |= SP_SVM_F_SVM;

    if (max_leaf >= 0x8000000Au) {
        svm_cpuid(0x8000000Au, 0, regs);
        feats = ((u64)regs[3] << 32) | regs[0];
        if (regs[3] & 1u) f |= SP_SVM_F_NPT;               /* EDX[NPT] */
    }

    svm_cpuid(1, 0, regs);
    if (regs[2] & (1u << 31)) f |= SP_SVM_F_HYPERVISOR;    /* ECX[31]  */

    efer = svm_read_msr(SVM_MSR_EFER);
    if (efer & SVM_EFER_SVME) f |= SP_SVM_F_SVME;

    vmcr = svm_read_msr(SVM_MSR_VM_CR);
    if (vmcr & SVM_VM_CR_SVMDIS) f |= SP_SVM_F_SVMDIS;
    if (vmcr & SVM_VM_CR_LOCK) f |= SP_SVM_F_LOCK;

    *flags_out = f;
    *feats_out = feats;
    *vmcr_out = vmcr;
    *efer_out = efer;

    if (f & SP_SVM_F_HYPERVISOR) return SP_SVM_ST_HYPERVISOR;
    if ((vmcr & SVM_VM_CR_SVMDIS) && (vmcr & SVM_VM_CR_LOCK))
        return SP_SVM_ST_SVMDIS;
    return SP_SVM_ST_OK;
}

/* Host caps captured by svm_start before the first VMRUN.  While the guest is
 * live, a fresh svm_caps() would see the masked CPUID and the emulated
 * VM_CR/EFER, so every live query goes through this instead. */
static void svm_cached_caps(u32* flags, u64* feats, u64* vmcr, u64* efer) {
    *flags = g_hv.cap_flags;
    *feats = g_hv.cap_feats;
    *vmcr = g_hv.cap_vmcr;
    *efer = g_hv.cap_efer;
}

static void svm_publish(SP_SVM_RESULT* out, const SVM_CTX* ctx, u32 stage,
                        u32 flags, u64 feats, u64 vmcr, u64 efer, u64 cr3) {
    SP_SVM_RESULT r;
    svm_zero(&r, sizeof r);
    r.stage = stage;
    r.flags = flags;
    r.svm_features = feats;
    r.vm_cr = vmcr;
    r.host_efer = efer;
    r.host_cr3 = cr3;
    if (ctx) {
        r.exits = ctx->exits;
        r.last_exit = ctx->last_exit;
        r.cpuid_exits = ctx->cpuid_exits;
        r.hlt_exits = ctx->hlt_exits;
        r.msr_exits = ctx->msr_exits;
        r.exc_exits = ctx->exc_exits;
        r.invalid = ctx->invalid;
        r.cpuid_leaf = ctx->cpuid_leaf;
        r.cpuid_rax = ctx->cpuid_rax;
        r.cpuid_rbx = ctx->cpuid_rbx;
        r.cpuid_rcx = ctx->cpuid_rcx;
        r.cpuid_rdx = ctx->cpuid_rdx;
    }
    *out = r;
}

/* ---- enable / disable --------------------------------------------------- */
static u32 svm_enable(u64 hsave_pa, u64* vmcr_orig, int* vmcr_changed) {
    u64 vmcr = svm_read_msr(SVM_MSR_VM_CR);
    u64 e;

    *vmcr_orig = vmcr;
    *vmcr_changed = 0;

    if (vmcr & SVM_VM_CR_SVMDIS) {
        if (vmcr & SVM_VM_CR_LOCK) return SP_SVM_ST_SVMDIS;
        svm_write_msr(SVM_MSR_VM_CR, vmcr & ~SVM_VM_CR_SVMDIS);
        if (svm_read_msr(SVM_MSR_VM_CR) & SVM_VM_CR_SVMDIS)
            return SP_SVM_ST_ENABLE;
        *vmcr_changed = 1;
    }

    svm_write_msr(SVM_MSR_VM_HSAVE_PA, hsave_pa);
    if (svm_read_msr(SVM_MSR_VM_HSAVE_PA) != hsave_pa)
        return SP_SVM_ST_ENABLE;

    e = svm_read_msr(SVM_MSR_EFER);
    svm_write_msr(SVM_MSR_EFER, e | SVM_EFER_SVME);
    if (!(svm_read_msr(SVM_MSR_EFER) & SVM_EFER_SVME))
        return SP_SVM_ST_ENABLE;
    return SP_SVM_ST_OK;
}

/* Verify the fields VMRUN is about to load.  A mismatch aborts before the
 * instruction runs; an invalid VMCB would otherwise exit with -1 and cost a
 * full apply/reboot cycle to diagnose. */
static int svm_verify_vmcb(const SVM_VMCB* g, u64 mem_pa, u64 guest_stack) {
    u32 m1, m2;
    m1 = SVM_INTERCEPT_MISC1_INTR | SVM_INTERCEPT_MISC1_NMI |
         SVM_INTERCEPT_MISC1_INVD | SVM_INTERCEPT_MISC1_CPUID |
         SVM_INTERCEPT_MISC1_HLT | SVM_INTERCEPT_MISC1_IOIO |
         SVM_INTERCEPT_MISC1_MSR_PROT | SVM_INTERCEPT_MISC1_TASK_SWITCH |
         SVM_INTERCEPT_MISC1_SHUTDOWN;
    m2 = SVM_INTERCEPT_MISC2_VMRUN | SVM_INTERCEPT_MISC2_VMMCALL |
         SVM_INTERCEPT_MISC2_VMLOAD | SVM_INTERCEPT_MISC2_VMSAVE |
         SVM_INTERCEPT_MISC2_STGI | SVM_INTERCEPT_MISC2_CLGI |
         SVM_INTERCEPT_MISC2_SKINIT | SVM_INTERCEPT_MISC2_WBINVD;

    if (g->control.intercept_exception != 0xFFFFFFFFu) return 0;
    if (g->control.intercept_misc1 != m1) return 0;
    if (g->control.intercept_misc2 != m2) return 0;
    if (g->control.iopm_base_pa != mem_pa + SVM_IOPM) return 0;
    if (g->control.msrpm_base_pa != mem_pa + SVM_MSRPM) return 0;
    if (g->control.guest_asid != 1) return 0;
    if (g->control.tlb_control != SVM_TLB_CONTROL_FLUSH_ALL) return 0;
    if (g->control.np_enable != 0) return 0;

    if (g->state.efer != SVM_EFER_SVME) return 0;
    if (g->state.cr0 != 0x11u) return 0;
    if (g->state.cr3 != 0 || g->state.cr4 != 0) return 0;
    if (g->state.rflags != 0x2u) return 0;
    if (g->state.rip != mem_pa + SVM_CODE) return 0;
    if (g->state.rsp != guest_stack) return 0;
    if (g->state.cpl != 0) return 0;
    if (g->state.cs_attrib != SVM_SEG_CODE_32) return 0;
    if (g->state.ds_attrib != SVM_SEG_DATA_32) return 0;
    if (g->state.g_pat != SVM_PAT_DEFAULT) return 0;
    return 1;
}

/* ---- #VMEXIT handler ---------------------------------------------------- */
/* The assembly loops already VMSAVE the guest hidden state and VMLOAD the
 * host hidden state before calling in, so the handler runs with the host GS
 * base and never touches the guest's hidden state directly. */
static int svm_exit_sandbox(SVM_CTX* ctx) {
    SVM_VMCB* g;
    u64 xc;
    u32 code;

    if (!ctx || !ctx->vmcb_va) return 1;
    g = (SVM_VMCB*)ctx->vmcb_va;

    ++ctx->exits;
    xc = g->control.exit_code;
    ctx->last_exit = xc;
    if (xc > 0xFFFFu || ctx->exits > SVM_EXIT_CAP) {
        ctx->invalid = xc;
        return 1;
    }
    code = (u32)xc;

    switch (code) {
    case SVM_EXIT_CPUID: {
        u32 regs[4];
        u32 leaf = (u32)g->state.rax;
        /* VMRUN loads only RAX, RSP and RIP from the VMCB; the sub-leaf is in
         * the live RCX and was captured by the assembly loop. */
        u32 sub = (u32)ctx->regs[SV_RCX];

        svm_cpuid(leaf, sub, regs);
        ctx->cpuid_leaf = leaf;
        ctx->cpuid_rax = regs[0];
        ctx->cpuid_rbx = regs[1];
        ctx->cpuid_rcx = regs[2];
        ctx->cpuid_rdx = regs[3];

        /* RAX and RIP are loaded from the VMCB by the next VMRUN; the other
         * GPRs are restored by the assembly loop from ctx->regs. */
        g->state.rax = regs[0];
        g->state.rip = g->control.n_rip;
        ctx->regs[SV_RAX] = regs[0];
        ctx->regs[SV_RBX] = regs[1];
        ctx->regs[SV_RCX] = regs[2];
        ctx->regs[SV_RDX] = regs[3];

        if (++ctx->cpuid_exits > SVM_CPUID_CAP) {
            ctx->invalid = SVM_EXIT_CPUID;
            return 1;
        }
        return 0;
    }
    case SVM_EXIT_HLT:
        ++ctx->hlt_exits;
        return 1;

    case SVM_EXIT_INTR:
        /* IF=0 in the guest and IRQs are masked at VMRUN, so this is not a
         * normal event.  Stop instead of risking a loop on a stale vector. */
        ctx->invalid = xc;
        return 1;

    case SVM_EXIT_NMI:
        ctx->invalid = xc;
        return 1;

    case SVM_EXIT_MSR:
        ++ctx->msr_exits;
        ctx->invalid = xc;
        return 1;

    default:
        if (code >= SVM_EXIT_EXCEPTION_DE && code <= 0x005Fu)
            ++ctx->exc_exits;
        ctx->invalid = xc;
        return 1;
    }
}

/* ---- handler dispatch --------------------------------------------------- */
static int svm_exit_live(SVM_CTX* ctx);
static u64  svm_eff_ratio(u64 m0, u64 a0, u64 m1, u64 a1);
static u64  svm_eff_now(void);
static int  svm_cal_sweep_one(SVM_CPU* c, u32 samples);
static void svm_calibrate(u32 rounds);
static int  svm_cal_start(void);
static int  svm_cal_stop(void);

int svm_exit_handler(SVM_CTX* ctx) {
    if (!ctx) return 1;
    if (ctx->mode == SVM_MODE_LIVE) return svm_exit_live(ctx);
    return svm_exit_sandbox(ctx);
}

/* ---- probe -------------------------------------------------------------- */
int svm_probe(SP_SVM_RESULT* out) {
    u32 flags = 0, stage;
    u64 feats = 0, vmcr = 0, efer = 0, cr3;

    cr3 = svm_read_cr3();
    if (g_hv.active) {
        svm_cached_caps(&flags, &feats, &vmcr, &efer);
        svm_publish(out, 0, SP_SVM_ST_OK, flags | SP_SVM_F_LIVE, feats, vmcr,
                    efer, cr3);
        out->host_flags = g_hv.tsc_credit & 0xFFFFFFFFull;
        return 1;
    }
    stage = svm_caps(&flags, &feats, &vmcr, &efer);
    svm_publish(out, 0, stage, flags, feats, vmcr, efer, cr3);
    return stage == SP_SVM_ST_OK;
}

/* ---- sandbox self-test --------------------------------------------------- */
static void svm_shape_run(void* mem, u64 mem_pa, SVM_VMCB* g);

int svm_selftest(SP_SVM_RESULT* out) {
    static const u8 stub[11] = {
        0xB8, 0x78, 0x56, 0x34, 0x12,   /* mov eax, 12345678h */
        0x31, 0xC9,                     /* xor ecx, ecx       */
        0x0F, 0xA2,                     /* cpuid              */
        0xF4                            /* hlt                */
    };
    SP_SVM_RESULT r;
    SVM_CTX ctx;
    SVM_VMCB* g;
    void* mem = 0;
    u64 mem_pa = 0, guest_stack = 0;
    u64 feats = 0, vmcr0 = 0, efer0 = 0, cr3;
    u32 flags = 0, stage;
    int vmcr_changed = 0, irq_off = 0;
    u64 off;
    u32 i;

    svm_zero(&ctx, sizeof ctx);
    svm_zero(&r, sizeof r);
    cr3 = svm_read_cr3();

    /* MmAllocateContiguousMemorySpecifyCache requires PASSIVE_LEVEL, and the
     * EFER/VM_CR writes must not be preempted onto another CPU.  Refuse
     * anywhere else instead of risking a bugcheck. */
    if (KeGetCurrentIrql() != 0) {
        svm_publish(out, 0, SP_SVM_ST_IRQL, 0, 0, 0, 0, cr3);
        return 0;
    }

    /* The sandbox test needs the processors to itself.  With the live
     * hypervisor up, every VM_CR/EFER write the test makes is intercepted and
     * swallowed, so it can only fail with a misleading stage while adding
     * noise to the per-CPU counters.  Report the state instead. */
    if (g_hv.active) {
        svm_publish(out, 0, SP_SVM_ST_ACTIVE, 0, 0, 0, 0, cr3);
        return 0;
    }

    stage = svm_caps(&flags, &feats, &vmcr0, &efer0);
    if (stage != SP_SVM_ST_OK) {
        svm_publish(out, 0, stage, flags, feats, vmcr0, efer0, cr3);
        return 0;
    }
    if (flags & SP_SVM_F_SVME) {
        svm_publish(out, &ctx, SP_SVM_ST_BUSY, flags, feats, vmcr0, efer0,
                    cr3);
        return 0;
    }
    ctx.host_cr3 = cr3;
    ctx.host_efer = efer0;

    {
        SVM_PA lo, hi, bnd;
        lo.LowPart = 0; lo.HighPart = 0;
        /* The 32-bit guest addresses its code and stack directly, so the
         * block must live below 4 GB. */
        hi.LowPart = 0xFFFFFFFFu; hi.HighPart = 0;
        bnd.LowPart = 0; bnd.HighPart = 0;
        mem = MmAllocateContiguousMemorySpecifyCache(SVM_BLOCK_BYTES, lo, hi,
                                                    bnd, 1 /* MmCached */);
    }
    if (!mem) {
        stage = SP_SVM_ST_ALLOC;
        goto done;
    }
    mem_pa = MmGetPhysicalAddress(mem);
    if (!mem_pa || mem_pa > 0xFFFFFFFFull - SVM_BLOCK_BYTES) {
        stage = SP_SVM_ST_ALLOC;
        goto done;
    }
    for (off = 0; off < SVM_BLOCK_BYTES; off += 0x1000) {
        if (MmGetPhysicalAddress((u8*)mem + off) != mem_pa + off) {
            stage = SP_SVM_ST_VERIFY;
            goto done;
        }
    }

    svm_zero(mem, SVM_BLOCK_BYTES);
    svm_fill((u8*)mem + SVM_MSRPM, 0x2000, 0xFF);
    svm_fill((u8*)mem + SVM_IOPM, 0x3000, 0xFF);

    for (i = 0; i < sizeof stub; ++i)
        ((u8*)mem)[SVM_CODE + i] = stub[i];
    for (i = 0; i < sizeof stub; ++i) {
        if (((u8*)mem)[SVM_CODE + i] != stub[i]) {
            stage = SP_SVM_ST_VERIFY;
            goto done;
        }
    }

    g = (SVM_VMCB*)((u8*)mem + SVM_GUEST_VMCB);
    g->control.intercept_exception = 0xFFFFFFFFu;
    g->control.intercept_misc1 =
        SVM_INTERCEPT_MISC1_INTR | SVM_INTERCEPT_MISC1_NMI |
        SVM_INTERCEPT_MISC1_INVD | SVM_INTERCEPT_MISC1_CPUID |
        SVM_INTERCEPT_MISC1_HLT | SVM_INTERCEPT_MISC1_IOIO |
        SVM_INTERCEPT_MISC1_MSR_PROT | SVM_INTERCEPT_MISC1_TASK_SWITCH |
        SVM_INTERCEPT_MISC1_SHUTDOWN;
    g->control.intercept_misc2 =
        SVM_INTERCEPT_MISC2_VMRUN | SVM_INTERCEPT_MISC2_VMMCALL |
        SVM_INTERCEPT_MISC2_VMLOAD | SVM_INTERCEPT_MISC2_VMSAVE |
        SVM_INTERCEPT_MISC2_STGI | SVM_INTERCEPT_MISC2_CLGI |
        SVM_INTERCEPT_MISC2_SKINIT | SVM_INTERCEPT_MISC2_WBINVD;
    g->control.iopm_base_pa = mem_pa + SVM_IOPM;
    g->control.msrpm_base_pa = mem_pa + SVM_MSRPM;
    g->control.guest_asid = 1;
    g->control.tlb_control = SVM_TLB_CONTROL_FLUSH_ALL;
    g->control.np_enable = 0;

    svm_cli();
    irq_off = 1;
    stage = svm_enable(mem_pa + SVM_HOST_SAVE, &vmcr0, &vmcr_changed);
    if (stage != SP_SVM_ST_OK) goto done;

    /* Capture the hidden state for both sides after EFER.SVME is set.  The
     * host copy is what svm_exit_handler() reloads on every exit; taking it
     * before the write would drop SVME out from under the next VMRUN. */
    svm_vmsave(mem_pa + SVM_GUEST_VMCB);
    svm_vmsave(mem_pa + SVM_HOST_VMCB);

    guest_stack = mem_pa + SVM_STACK + 0x1000 - 0x10;

    g->state.es_selector = 0x10;
    g->state.es_attrib = SVM_SEG_DATA_32;
    g->state.es_limit = 0xFFFFFFFFu;
    g->state.es_base = 0;
    g->state.cs_selector = 0x08;
    g->state.cs_attrib = SVM_SEG_CODE_32;
    g->state.cs_limit = 0xFFFFFFFFu;
    g->state.cs_base = 0;
    g->state.ss_selector = 0x10;
    g->state.ss_attrib = SVM_SEG_DATA_32;
    g->state.ss_limit = 0xFFFFFFFFu;
    g->state.ss_base = 0;
    g->state.ds_selector = 0x10;
    g->state.ds_attrib = SVM_SEG_DATA_32;
    g->state.ds_limit = 0xFFFFFFFFu;
    g->state.ds_base = 0;
    g->state.fs_selector = 0x10;
    g->state.fs_attrib = SVM_SEG_DATA_32;
    g->state.fs_limit = 0xFFFFFFFFu;
    g->state.fs_base = 0;
    g->state.gs_selector = 0x10;
    g->state.gs_attrib = SVM_SEG_DATA_32;
    g->state.gs_limit = 0xFFFFFFFFu;
    g->state.gs_base = 0;

    g->state.gdtr_selector = 0;
    g->state.gdtr_attrib = 0;
    g->state.gdtr_limit = 0xFFFFu;
    g->state.gdtr_base = 0;
    g->state.idtr_selector = 0;
    g->state.idtr_attrib = 0;
    g->state.idtr_limit = 0xFFFFu;
    g->state.idtr_base = 0;
    g->state.ldtr_selector = 0;
    g->state.ldtr_attrib = SVM_SEG_LDTR_16;
    g->state.ldtr_limit = 0xFFFFu;
    g->state.ldtr_base = 0;
    g->state.tr_selector = 0;
    g->state.tr_attrib = SVM_SEG_TR_16;
    g->state.tr_limit = 0xFFFFu;
    g->state.tr_base = 0;
    g->state.cpl = 0;

    /* SVME stays set in the guest EFER, as KVM's svm_set_efer does.  VMRUN and
     * its siblings are intercepted, so the guest cannot use it. */
    g->state.efer = SVM_EFER_SVME;
    g->state.cr4 = 0;
    g->state.cr3 = 0;
    g->state.cr0 = 0x11u;             /* PE | ET, paging off */
    g->state.dr7 = 0x400u;
    g->state.dr6 = 0xFFFF0FF0u;
    g->state.rflags = 0x2u;           /* IF=0 */
    g->state.rip = mem_pa + SVM_CODE;
    g->state.rsp = guest_stack;
    g->state.rax = 0;
    g->state.star = 0;
    g->state.lstar = 0;
    g->state.cstar = 0;
    g->state.sfmask = 0;
    g->state.kernel_gs_base = 0;
    g->state.sysenter_cs = 0;
    g->state.sysenter_esp = 0;
    g->state.sysenter_eip = 0;
    g->state.cr2 = 0;
    g->state.g_pat = SVM_PAT_DEFAULT;
    g->state.dbg_ctl = 0;
    g->state.br_from = 0;
    g->state.br_to = 0;
    g->state.last_excp_from = 0;
    g->state.last_excp_to = 0;

    if (!svm_verify_vmcb(g, mem_pa, guest_stack)) {
        stage = SP_SVM_ST_VERIFY;
        goto done;
    }

    /* Serialize the stores above before the guest fetches the stub. */
    {
        u32 tmp[4];
        svm_cpuid(0, 0, tmp);
    }

    ctx.vmcb_pa = mem_pa + SVM_GUEST_VMCB;
    ctx.host_vmcb_pa = mem_pa + SVM_HOST_VMCB;
    ctx.host_save_pa = mem_pa + SVM_HOST_SAVE;
    ctx.vmcb_va = (u64)g;

    (void)svm_sandbox_run(&ctx);
    /* The loop cleared EFER.SVME and left interrupts masked; the done block
     * below runs svm_sti() after the MSR state is final. */

    if (ctx.invalid) {
        stage = SP_SVM_ST_BADEXIT;
    } else if (ctx.exits != 2 || ctx.cpuid_exits != 1 ||
               ctx.hlt_exits != 1 || ctx.cpuid_leaf != SVM_CPUID_MAGIC) {
        stage = SP_SVM_ST_BADEXIT;
    } else {
        stage = SP_SVM_ST_OK;
        flags |= SP_SVM_F_RAN;
    }

    /* The block is still allocated and this processor is still enabled, so
     * probe the live VMCB shape here while a refusal costs nothing but a
     * report line.  Results are appended to the reply after svm_publish. */
    svm_shape_run(mem, mem_pa, g);

done:
    /* Success path: the assembly loop already cleared SVME and re-enabled
     * interrupts.  Every early exit still needs both steps here. */
    {
        u64 e = svm_read_msr(SVM_MSR_EFER);
        if (e & SVM_EFER_SVME) {
            svm_write_msr(SVM_MSR_EFER, e & ~SVM_EFER_SVME);
            if (svm_read_msr(SVM_MSR_EFER) & SVM_EFER_SVME)
                stage = SP_SVM_ST_ENABLE;
        }
    }
    if (irq_off) {
        svm_sti();
        irq_off = 0;
    }
    if (vmcr_changed) {
        svm_write_msr(SVM_MSR_VM_CR, vmcr0);
        if ((svm_read_msr(SVM_MSR_VM_CR) & SVM_VM_CR_SVMDIS) ==
            (vmcr0 & SVM_VM_CR_SVMDIS))
            flags |= SP_SVM_F_VMCR;
    }
    if (mem) MmFreeContiguousMemory(mem);
    svm_publish(out, &ctx, stage, flags, feats, vmcr0, efer0, cr3);
    /* Live-shape probe results (see svm_shape_run).  host_flags bit 63 marks
     * the block as valid; cpus_total/cpus_running carry the counts and the
     * per-slot arrays carry one row per variant. */
    if (g_shape.n) {
        u32 v;
        out->host_flags = 0x8000000000000000ull | (u64)g_shape.ok;
        out->cpus_total = g_shape.n;
        out->cpus_running = 0;
        for (v = 0; v < g_shape.n && v < SP_SVM_CPU_SLOTS; ++v) {
            out->cpu_index[v] = v;
            out->cpu_state[v] = (u32)g_shape.exits[v];
            out->cpu_fail[v] = g_shape.res[v] |
                               (g_shape.res[v] ? 0x10000u : 0u);
            out->cpu_last_exit[v] = g_shape.last[v];
            if (!g_shape.res[v]) ++out->cpus_running;
        }
        out->fail_mask = g_shape.ok;
    }
    return stage == SP_SVM_ST_OK;
}

/* Pin the current thread to one processor and make sure the migration has
 * actually happened before the caller touches that processor's VMCB.  A
 * thread that keeps running on its previous processor until the next
 * scheduling point would otherwise capture a context (and install an HSAVE
 * pointer) for the wrong core.
 *
 * The processor index -> (group, number) mapping comes from the kernel, not
 * from a local assumption: KeSetSystemGroupAffinityThread interprets the mask
 * inside the thread's group, and the verification compares the group as well
 * as the number.  Success is *the observed processor*, never the value the
 * affinity call returns (a zero previous mask is a legal return and must not
 * be mistaken for a failed pin).
 *
 * Returns 1 on success with the previous group affinity in *saved, or 0 with
 * a diagnostic in *why: 1 = the index has no active processor, otherwise
 * 0x100 + the processor number last observed (0xFF when it was not in group
 * 0) = the thread never became current on the target.  The value is kept
 * below 0x200 so the aggregate reporting can pack it into 16 bits. */
static int svm_pin(u64 index, SVM_GAFF* saved, u32* why) {
    SVM_PROC_NUM want, cur;
    SVM_GAFF aff;
    long long d = -1000ll;          /* 100 us; yields to the scheduler */
    u32 seen = 0;
    int n;

    if (why) *why = 0;
    svm_zero(saved, sizeof *saved);
    if (KeGetProcessorNumberFromIndex((u32)index, &want) < 0) {
        if (why) *why = 1u;
        return 0;
    }

    aff.mask = 1ull << want.number;
    aff.group = want.group;
    aff.reserved[0] = aff.reserved[1] = aff.reserved[2] = 0;
    KeSetSystemGroupAffinityThread(&aff, saved);

    for (n = 0; n < 100; ++n) {
        cur.group = 0; cur.number = 0; cur.reserved = 0;
        KeGetCurrentProcessorNumberEx(&cur);
        seen = (cur.group == 0) ? (u32)cur.number : 0xFFu;
        if (cur.group == want.group && cur.number == want.number) return 1;
        KeDelayExecutionThread(0, 0, &d);
    }
    KeRevertToUserGroupAffinityThread(saved);
    svm_zero(saved, sizeof *saved);
    if (why) *why = 0x100u + seen;
    return 0;
}

static void svm_unpin(SVM_GAFF* saved) {
    KeRevertToUserGroupAffinityThread(saved);
}

/* ---- live: small helpers ------------------------------------------------ */
static u32 svm_seg_limit(u16 sel, u64 gdt_base) {
    const u8* d;
    u32 limit;
    if ((sel & ~7u) == 0) return 0;
    d = (const u8*)(gdt_base + (sel & ~7u));
    limit = (u32)d[0] | ((u32)d[1] << 8) | ((u32)(d[6] & 0x0Fu) << 16);
    if (d[6] & 0x80u) limit = (limit << 12) | 0xFFFu;
    return limit;
}

static u16 svm_seg_attrib(u16 sel, u64 gdt_base) {
    const u8* d;
    if ((sel & ~7u) == 0) return 0;
    d = (const u8*)(gdt_base + (sel & ~7u));
    return (u16)(d[5] | ((u32)(d[6] & 0xF0u) << 4));
}

/* ---- live-shape probe ---------------------------------------------------- */
/* A refused first VMRUN (VMEXIT_INVALID) says nothing about *which* field the
 * processor disliked, and the live launch cannot be bisected: the guest is the
 * running OS.  This probe builds the very same VMCB shape inside the B1
 * sandbox block - long mode, real CR0/CR2/CR3/CR4/DR6/DR7/PAT/EFER, the real
 * GDT/IDT and segment descriptors, the live intercept set - but points the
 * guest at a three-instruction stub in this image (CPUID, HLT), so a launch
 * that is *accepted* is harmless.  The baseline is then re-run once per
 * single-field variation; a variation that is accepted localizes the field
 * that breaks the real launch. */

#define SHAPE_OV_DR      0x0001u   /* architectural DR6/DR7                */
#define SHAPE_OV_EFER    0x0002u   /* guest EFER without SVME              */
#define SHAPE_OV_CR3     0x0004u   /* CR3 without the PCID low bits        */
#define SHAPE_OV_CR4     0x0008u   /* CR4 without PCIDE                    */
#define SHAPE_OV_RFLAGS  0x0010u   /* RFLAGS = 0x2                         */
#define SHAPE_OV_MISC2   0x0020u   /* no misc2 intercepts at all           */
#define SHAPE_OV_EXCP    0x0040u   /* intercept every exception vector     */
#define SHAPE_OV_CR0     0x0080u   /* minimal CR0 (PE|PG|ET|NE|WP)         */
#define SHAPE_OV_SEGS    0x0100u   /* FS/GS as flat data selectors         */

static void svm_shape_fill(SVM_VMCB* g, const SVM_CONTEXT* cap,
                           const SVM_DTR* gdt, const SVM_DTR* idt,
                           u64 iopm_pa, u64 msrpm_pa, u64 guest_rsp, u32 ov) {
    u64 efer;

    svm_zero(g, sizeof *g);

    g->control.intercept_misc1 =
        SVM_INTERCEPT_MISC1_CPUID | SVM_INTERCEPT_MISC1_MSR_PROT |
        SVM_INTERCEPT_MISC1_HLT | SVM_INTERCEPT_MISC1_SHUTDOWN;
    g->control.intercept_misc2 =
        SVM_INTERCEPT_MISC2_VMRUN | SVM_INTERCEPT_MISC2_VMMCALL |
        SVM_INTERCEPT_MISC2_VMLOAD | SVM_INTERCEPT_MISC2_VMSAVE |
        SVM_INTERCEPT_MISC2_STGI | SVM_INTERCEPT_MISC2_CLGI |
        SVM_INTERCEPT_MISC2_SKINIT;
    g->control.intercept_exception = 0;
    g->control.iopm_base_pa = iopm_pa;
    g->control.msrpm_base_pa = msrpm_pa;
    g->control.guest_asid = 1u;
    g->control.tlb_control = SVM_TLB_CONTROL_FLUSH_ALL;
    g->control.np_enable = 0;

    g->state.gdtr_base = gdt->base;
    g->state.gdtr_limit = gdt->limit;
    g->state.idtr_base = idt->base;
    g->state.idtr_limit = idt->limit;

    g->state.cs_selector = cap->SegCs;
    g->state.cs_attrib = svm_seg_attrib(cap->SegCs, gdt->base);
    g->state.cs_limit = svm_seg_limit(cap->SegCs, gdt->base);
    g->state.ss_selector = cap->SegSs;
    g->state.ss_attrib = svm_seg_attrib(cap->SegSs, gdt->base);
    g->state.ss_limit = svm_seg_limit(cap->SegSs, gdt->base);
    g->state.ds_selector = cap->SegDs;
    g->state.ds_attrib = svm_seg_attrib(cap->SegDs, gdt->base);
    g->state.ds_limit = svm_seg_limit(cap->SegDs, gdt->base);
    g->state.es_selector = cap->SegEs;
    g->state.es_attrib = svm_seg_attrib(cap->SegEs, gdt->base);
    g->state.es_limit = svm_seg_limit(cap->SegEs, gdt->base);

    g->state.cpl = 0;
    g->state.cr0 = svm_read_cr0();
    g->state.cr2 = svm_read_cr2();
    g->state.cr3 = svm_read_cr3();
    g->state.cr4 = svm_read_cr4();
    g->state.dr6 = svm_read_dr6();
    g->state.dr7 = svm_read_dr7();
    g->state.g_pat = svm_read_pat();
    efer = svm_read_msr(SVM_MSR_EFER);
    /* VMRUN rejects a VMCB whose EFER.SVME is clear (APM vol 2, "Canonicalization
     * and Consistency Checks": "EFER.SVME is zero" is illegal guest state).
     * The live path reads EFER *after* svm_enable(), so it always carries SVME;
     * this fill runs before the MSR is written, so set it explicitly.  Without
     * this the probe measured an invalid VMCB for every variant. */
    g->state.efer = efer | SVM_EFER_SVME;
    g->state.rflags = cap->EFlags | 0x200u;
    g->state.rip = (u64)(void*)svm_shape_stub;
    g->state.rsp = guest_rsp;
    g->state.rax = 0;

    if (ov & SHAPE_OV_DR) {
        g->state.dr6 = 0xFFFF0FF0u;
        g->state.dr7 = 0x400u;
    }
    if (ov & SHAPE_OV_EFER) g->state.efer = efer & ~SVM_EFER_SVME;
    if (ov & SHAPE_OV_CR3) g->state.cr3 &= ~0xFFFull;
    if (ov & SHAPE_OV_CR4) {
        g->state.cr4 &= ~(1ull << 17);      /* PCIDE  */
        g->state.cr3 &= ~0xFFFull;          /* matching PCID */
    }
    if (ov & SHAPE_OV_RFLAGS) g->state.rflags = 0x2u;
    if (ov & SHAPE_OV_MISC2) g->control.intercept_misc2 = 0;
    if (ov & SHAPE_OV_EXCP) g->control.intercept_exception = 0xFFFFFFFFu;
    if (ov & SHAPE_OV_CR0) g->state.cr0 = 0x80000011u;
    if (ov & SHAPE_OV_SEGS) {
        g->state.fs_selector = cap->SegDs;
        g->state.fs_attrib = svm_seg_attrib(cap->SegDs, gdt->base);
        g->state.fs_limit = svm_seg_limit(cap->SegDs, gdt->base);
        g->state.gs_selector = cap->SegDs;
        g->state.gs_attrib = svm_seg_attrib(cap->SegDs, gdt->base);
        g->state.gs_limit = svm_seg_limit(cap->SegDs, gdt->base);
    }
}

/* Run every variation on the processor that is already enabled for the
 * sandbox.  Each run leaves EFER.SVME clear and interrupts masked, exactly
 * like the 32-bit test, so SVM is re-armed per variant. */
static void svm_shape_run(void* mem, u64 mem_pa, SVM_VMCB* g) {
    static const u32 ov[SVM_SHAPE_MAX] = {
        0,
        SHAPE_OV_DR,
        SHAPE_OV_EFER,
        SHAPE_OV_CR3,
        SHAPE_OV_CR4,
        SHAPE_OV_RFLAGS,
        SHAPE_OV_MISC2,
        SHAPE_OV_EXCP,
        SHAPE_OV_CR0,
        SHAPE_OV_SEGS,
    };
    SVM_CONTEXT cap;
    SVM_DTR gdt, idt;
    SVM_CTX ctx;
    u64 guest_rsp = (u64)((u8*)mem + SVM_STACK + 0x1000 - 0x10);
    u32 v;

    svm_zero(&g_shape, sizeof g_shape);
    g_shape.n = (u32)(sizeof ov / sizeof ov[0]);

    RtlCaptureContext(&cap);
    svm_read_gdt(&gdt);
    svm_read_idt(&idt);

    for (v = 0; v < g_shape.n; ++v) {
        u64 e;

        svm_zero(&ctx, sizeof ctx);
        ctx.vmcb_pa = mem_pa + SVM_GUEST_VMCB;
        ctx.host_vmcb_pa = mem_pa + SVM_HOST_VMCB;
        ctx.host_save_pa = mem_pa + SVM_HOST_SAVE;
        ctx.vmcb_va = (u64)g;
        ctx.nrips = 1;

        svm_shape_fill(g, &cap, &gdt, &idt, mem_pa + SVM_IOPM,
                       mem_pa + SVM_MSRPM, guest_rsp, ov[v]);

        svm_cli();
        e = svm_read_msr(SVM_MSR_EFER);
        svm_write_msr(SVM_MSR_EFER, e | SVM_EFER_SVME);
        if (!(svm_read_msr(SVM_MSR_EFER) & SVM_EFER_SVME)) {
            g_shape.res[v] = 3;
            svm_sti();
            continue;
        }

        /* Hidden state for the guest, as svm_prepare_cpu does before VMRUN. */
        svm_vmsave(mem_pa + SVM_GUEST_VMCB);

        /* Resume point after the hidden-state save, exactly like the live
         * prepare path: the VMRUN loads RIP/RSP/RAX/RFLAGS from the VMCB, so
         * the variant's overrides must be the last thing written. */
        g->state.rip = (u64)(void*)svm_shape_stub;
        g->state.rsp = guest_rsp;
        g->state.rax = 0;
        if (ov[v] & SHAPE_OV_RFLAGS) g->state.rflags = 0x2u;

        (void)svm_sandbox_run(&ctx);

        g_shape.exits[v] = ctx.exits;
        g_shape.last[v] = ctx.last_exit;
        if (ctx.invalid) {
            g_shape.res[v] = 1;
        } else if (ctx.hlt_exits != 1 || ctx.cpuid_exits != 1) {
            g_shape.res[v] = 2;
        } else {
            g_shape.res[v] = 0;
            g_shape.ok |= 1u << v;
        }
    }
}

/* MSRPM: three 0x2000-MSR windows at byte offsets 0x0000/0x0800/0x1000, two
 * bits (read, write) per MSR. */
static void svm_msrpm_set(u8* map, u32 msr, int rd, int wr) {
    u32 index, base, byte, bit;
    if (msr <= 0x1FFFu) { index = msr; base = 0x0000u; }
    else if (msr >= 0xC0000000u && msr <= 0xC0001FFFu) {
        index = msr - 0xC0000000u; base = 0x0800u;
    } else if (msr >= 0xC0010000u && msr <= 0xC0011FFFu) {
        index = msr - 0xC0010000u; base = 0x1000u;
    } else return;

    byte = base + (index >> 2);
    bit = (index & 3u) * 2u;
    if (rd) map[byte] |= (u8)(1u << bit);
    if (wr) map[byte] |= (u8)(1u << (bit + 1u));
}

static void svm_inject_ud(SVM_VMCB* g) {
    /* Valid exception, vector 6 (#UD), no error code.  The VMCB keeps the RIP
     * of the intercepted instruction (hardware saves it there), which is where
     * real hardware reports #UD for VMMCALL/VMRUN. */
    g->control.event_inj = 0x80000306ull;
    g->control.tlb_control = SVM_TLB_CONTROL_FLUSH_ALL;
}

static void svm_inject_gp(SVM_VMCB* g) {
    /* #GP(0): valid exception, vector 13, error code present (0). */
    g->control.event_inj = 0x80000B0Dull;
    g->control.tlb_control = SVM_TLB_CONTROL_FLUSH_ALL;
}

/* Resume RIP after an intercepted instruction.  NextRIP is only written when
 * the processor implements it (CPUID Fn8000_000A EDX[3]); both intercepted
 * instruction classes are fixed length, so fall back to that instead of
 * re-executing the instruction forever. */
static u64 svm_step(SVM_CTX* ctx, SVM_VMCB* g, u64 len) {
    u64 n = g->control.n_rip;
    if (ctx->nrips && n != 0) return n;
    return g->state.rip + len;
}

/* Resume the guest after an instruction the handler emulated.  Hardware emits
 * the single-step #DB after the guest instruction, but #VMEXIT happens before
 * that point, so the handler must deliver the trap itself or the guest sees it
 * one instruction late.  That off-by-one is a documented hypervisor probe
 * (TF+CPUID and MOV SS+CPUID); the trap is injected at the post-instruction
 * RIP, exactly where bare metal reports it.  DR6 is filled with the same
 * reason bit (BS for the trap flag, BT for branch tracing) the hardware sets. */
static void svm_resume_emulated(SVM_CTX* ctx, SVM_VMCB* g, u64 len) {
    u64 reason = 0;

    g->state.rip = svm_step(ctx, g, len);
    if (g->state.rflags & SVM_RFLAGS_TF) reason |= SVM_DR6_BS;
    if (g->state.dbg_ctl & SVM_DEBUGCTL_BTF) reason |= SVM_DR6_BT;
    if (reason) {
        g->state.dr6 = (g->state.dr6 & ~0xFull) | reason;
        g->control.event_inj = SVM_EVENT_INJ_DB;
    }
    /* CPUID and MSR emulation never changes the address space, so a TLB
     * flush here would only add VMRUN latency (visible in timing probes and
     * in the guest's own performance). */
}

/* Leave guest mode for good: load the guest hidden state, re-enable the global
 * interrupt flag, drop EFER.SVME and hand the final RIP/RSP/RFLAGS/GPRs to the
 * assembly Done path.  Interrupts stay masked in RFLAGS until the assembly has
 * restored the guest stack and GPRs (it pops the guest RFLAGS last). */
static int svm_devirt_ex(SVM_CTX* ctx, u64 rip, u64 rsp, u64 rflags) {
    SVM_VMCB* g = (SVM_VMCB*)ctx->vmcb_va;

    ctx->guest_rip = rip;
    ctx->guest_rsp = rsp;
    ctx->guest_rflags = rflags;
    ctx->regs[SV_RAX] = g->state.rax;

    svm_vmload(ctx->vmcb_pa);
    svm_cli();
    svm_stgi();
    {
        u64 e = svm_read_msr(SVM_MSR_EFER);
        svm_write_msr(SVM_MSR_EFER, e & ~SVM_EFER_SVME);
    }
    return 1;
}

static int svm_devirt(SVM_CTX* ctx, u64 next_rip) {
    SVM_VMCB* g = (SVM_VMCB*)ctx->vmcb_va;
    return svm_devirt_ex(ctx, next_rip, g->state.rsp, g->state.rflags);
}

static int svm_fatal(SVM_CTX* ctx, u64 code) {
    SVM_VMCB* g = (SVM_VMCB*)ctx->vmcb_va;
    SVM_CPU* c = SVM_CPU_FROM_CTX(ctx);

    if (c) {
        c->state = SVM_CS_FAILED;
        g_hv.mask &= ~(1ull << c->index);
    }
    ctx->invalid = code;
    KeBugCheckEx(0xDEADC0DEull, code,
                 g ? g->control.exit_info1 : 0,
                 g ? g->control.exit_info2 : 0,
                 ctx->last_exit);
    return 1;
}

/* ---- live: MSR emulation ------------------------------------------------ */
/* MSR_PROT reports only the access type: EXITINFO1 is nonzero for a WRMSR and
 * zero for a RDMSR.  The MSR number never reaches the VMCB - it is still in
 * the guest's RCX, which is exactly how Linux KVM (svm/msr_interception) and
 * Microsoft's SimpleSvm sample decode this exit.  Reading the number from
 * EXITINFO1 turned every RDMSR into "MSR 0" and made EFER/VM_CR reads return
 * zero inside the guest. */
static int svm_exit_msr(SVM_CTX* ctx, SVM_VMCB* g) {
    int write = (g->control.exit_info1 != 0);
    u32 msr = (u32)ctx->regs[SV_RCX];
    u64 data = ((u64)(u32)g->state.rax) |
               ((u64)(u32)ctx->regs[SV_RDX] << 32);

    /* MSR_PROT fires before the privilege check, so a CPL3 RDMSR/WRMSR must
     * still fault with #GP instead of being emulated for user mode. */
    if (g->state.cpl != 0) {
        svm_inject_gp(g);
        return 0;
    }

    if (write) {
        if (msr == SVM_MSR_EFER) {
            u64 cur = g->state.efer;
            u64 val = data & ~SVM_EFER_SVME;
            /* LMA is read-only in EFER and LME cannot be toggled while the
             * guest is paged.  Fault like the hardware would: writing either
             * would leave an inconsistent VMCB behind and turn the next
             * VMRUN into VMEXIT_INVALID plus a bugcheck. */
            if ((val ^ cur) & SVM_EFER_LME) {
                svm_inject_gp(g);
                return 0;
            }
            val = (val & ~SVM_EFER_LMA) | (cur & SVM_EFER_LMA);
            g->state.efer = val | SVM_EFER_SVME;
        } else if (msr == SVM_MSR_VM_CR || msr == SVM_MSR_VM_HSAVE_PA) {
            /* Swallowed: the guest must not disable or retarget SVM. */
        } else {
            svm_write_msr(msr, data);
        }
        ++ctx->msr_writes;
    } else {
        if (msr == SVM_MSR_EFER)
            data = g->state.efer & ~SVM_EFER_SVME;
        else if (msr == SVM_MSR_VM_CR)
            data = SVM_CPU_FROM_CTX(ctx)->vmcr_orig;
        else if (msr == SVM_MSR_VM_HSAVE_PA)
            data = 0;
        else
            data = svm_read_msr(msr);

        g->state.rax = (u32)data;
        ctx->regs[SV_RDX] = (u32)(data >> 32);
        ++ctx->msr_reads;
    }

    svm_resume_emulated(ctx, g, 2);            /* RDMSR/WRMSR are 0F 30/32 */
    ++ctx->msr_exits;
    return 0;
}
/* ---- live: #VMEXIT handler ---------------------------------------------- */
/* The fastest CPUID a real processor of this part can show: 68 TSC ticks at
 * the boost clock, 102/136 at the base clock (hv_bare.dat).  A measured native
 * cost below this is not a CPUID, so the credit never pretends the instruction
 * was cheaper than physics. */
#define SVM_NATIVE_FLOOR 68ull
/* One clock step of this part: the native CPUID cost moves 68 -> 102 -> 136
 * (hv_bare.dat).  A larger jump in a single sample is a preemption. */
#define SVM_NATIVE_STEP  34ull
/* The most credit a single exit may hide (also used by the handler when it
 * rescales a locked credit for the current P-state). */
#define SVM_CAL_MAX     6000ull
/* The P-state signal is the hardware effective-frequency counter pair
 * (APERF/MPERF), read as a delta across consecutive exits: dMPERF/dAPERF is
 * P0/f_core, the exact factor the exit path's fixed cycle count scales with, so
 * no timing loop, no quantisation and no interrupt sensitivity remain. */

static int svm_exit_live_inner(SVM_CTX* ctx) {
    SVM_VMCB* g;
    SVM_CPU* c;
    u64 xc;
    u32 code;

    if (!ctx || !ctx->vmcb_va) return 1;
    g = (SVM_VMCB*)ctx->vmcb_va;
    c = SVM_CPU_FROM_CTX(ctx);

    ++ctx->exits;
    xc = g->control.exit_code;
    ctx->last_exit = xc;

    /* A failed first VMRUN is recoverable: devirtualize and let the launch
     * thread report the failure.  Any later INVALID means the VMCB was
     * damaged and the processor cannot be trusted. */
    if (xc == SVM_EXIT_INVALID) {
        if (ctx->exits == 1 && c->state == SVM_CS_LAUNCH) {
            c->state = SVM_CS_FAILED;
            c->fail_code = SP_SVM_FAIL_INVALID;
            c->fail_detail = 0;
            ctx->invalid = xc;
            /* VMRUN never entered the guest, so the VMCB's RSP/RFLAGS are
             * not authoritative: resume the launching thread at the context
             * captured before the attempt, whose stack is still intact. */
            return svm_devirt_ex(ctx, ctx->guest_rip, ctx->guest_rsp,
                                 ctx->guest_rflags);
        }
        return svm_fatal(ctx, xc);
    }

    code = (u32)xc;
    switch (code) {
    case SVM_EXIT_CPUID: {
        u32 regs[4];
        u32 leaf = (u32)g->state.rax;
        u32 sub = (u32)ctx->regs[SV_RCX];
        u64 t0, n;

        /* Run the instruction the guest asked for, at the clock this core is
         * running at right now, and time it: that is exactly what a native
         * CPUID costs on bare metal at this instant, and it is the reference
         * the calibration thread servos the visible price against.  Only leaf 0
         * is folded in, because that is the leaf the checker times.  The sample
         * is held at or above the fastest CPUID this part can show, and a rise
         * is clipped to one clock step, so a single preempted reading cannot
         * drag the reference by hundreds of ticks. */
        t0 = __rdtsc();
        svm_cpuid(leaf, sub, regs);
        n = __rdtsc() - t0;
        if (leaf == 0 && c) {
            u64 s = n < SVM_NATIVE_FLOOR ? SVM_NATIVE_FLOOR : n;

            if (c->native_cpuid && s > c->native_cpuid + SVM_NATIVE_STEP)
                s = c->native_cpuid + SVM_NATIVE_STEP;
            c->native_cpuid = c->native_cpuid
                              ? (c->native_cpuid * 3u + s) / 4u : s;

            /* The round trip the credit cancels is a fixed number of core
             * cycles, so a fixed credit lands on two different prices: ~950
             * ticks at boost and ~1190 at the base clock, i.e. 102 and 340 with
             * the same 850 credit.  The credit is therefore carried across
             * P-states by scaling the ROUND TRIP, not the credit:
             * rt_ref = credit_ref + price_ref is what the round trip cost at
             * the state ring 3 fitted it, a fixed cycle count costs
             * u/u_ref times as many TSC ticks at the current frequency, and
             * subtracting the same price again keeps the guest-visible figure
             * where it was fitted. */
            /* The P-state is read from the hardware's own effective-frequency
             * counters: MPERF counts at P0, APERF at the core's real clock,
             * both only in C0, so dMPERF/dAPERF = P0/f_core.  That is exactly
             * the factor the fixed-cycle exit path (and the round trip it is
             * part of) scales with, with no timing loop to quantise or to
             * catch an interrupt.  The ratio is sampled across consecutive
             * CPUID exits, which are close together; a reset or a gated
             * interval simply yields 0 and the previous credit is kept. */
            {
                u64 a = svm_read_msr(SVM_MSR_APERF);
                u64 m = svm_read_msr(SVM_MSR_MPERF);
                u64 g = svm_eff_ratio(c->mperf_last, c->aperf_last, m, a);

                c->mperf_last = m;
                c->aperf_last = a;
                if (g) {
                    u64 sm = c->clk_slow ? c->clk_slow : g;
                    long long d = (long long)g - (long long)sm;

                    /* The EMA runs whether or not the processor is locked: it
                     * is the average frequency of the exits that just happened,
                     * which is exactly the state a ring-3 measurement was taken
                     * in.  `svm_credit` records its knot against this value, so
                     * the anchor cannot end up in a different P-state than the
                     * price.
                     *
                     * 0x10021 tried to follow a large miss at once (anything
                     * over 2048 u) to cut the EMA's eight-exit lag.  It made
                     * the live probes read ~23 ticks below native and dropped
                     * p10 under 68 on two processors: a single APERF/MPERF
                     * window between CPUID exits is noisy enough to cross that
                     * threshold, and the snap turned the noise into price
                     * jitter.  The averaging stays. */
                    sm = (u64)((long long)sm + d / 8);
                    c->clk_slow = sm;
                    c->clk_last = sm;
                    c->u_last = g;
                    if (c->cal_locked && c->price_ref) {
                        long long cr;

                        if ((c->knots & 3u) == 3u &&
                            c->u_lo > c->u_hi + 1024u && c->a_lo > c->a_hi &&
                            /* The two knots must also agree with the
                             * proportional law to within 2%.  A base sample
                             * taken straight out of idle pairs an A from the
                             * 3.4 GHz state with a u from the 3.7 GHz one (the
                             * core ramps during the burst), e.g. (61800, 1292)
                             * instead of (65536, 1292); that tilts the line by
                             * ~5% and puts the idle price 35 ticks high.  When
                             * the pair disagrees, the boost knot's ratio is the
                             * honest model - R is very nearly C*u here (K~40
                             * ticks), and the ratio handles the per-exit ramp
                             * because it uses the instantaneous u. */
                            ((c->a_lo * c->u_hi > c->a_hi * c->u_lo
                                ? c->a_lo * c->u_hi - c->a_hi * c->u_lo
                                : c->a_hi * c->u_lo - c->a_lo * c->u_hi) * 50u
                             <= c->a_hi * c->u_lo)) {
                            /* Two measured knots: A(u) is the affine line
                             * through them.  The exit path is a fixed cycle
                             * count plus a frequency-independent real-time
                             * part, so A really is linear in u; interpolating
                             * between and extrapolating past the knots keeps
                             * the visible price exact in every state, including
                             * a boost above the fitted one. */
                            long long du = (long long)c->u_lo -
                                           (long long)c->u_hi;
                            long long dA = (long long)c->a_lo -
                                           (long long)c->a_hi;
                            long long A = (long long)c->a_hi +
                                          (dA * ((long long)sm -
                                                 (long long)c->u_hi)) / du;
                            cr = A - (long long)c->price_ref;
                        } else if ((c->knots & 3u) == 3u) {
                            /* Both knots exist but their pair is off the
                             * proportional law, so the line is not trusted.
                             * Scale the round trip of the *knot nearest the
                             * current state*, never credit_ref/clk_ref: the
                             * calibration re-anchors credit_ref on every
                             * correction while clk_ref still points at the
                             * boost knot, so a base-state credit_ref paired
                             * with the boost clk_ref multiplies the base
                             * round trip by the boost->base ratio a second
                             * time and reads ~250 ticks low.  A knot carries
                             * its own u and A, so the two always agree.
                             *
                             * `== 3u` is load-bearing: 0x1001F wrote this
                             * branch as `knots & 3u`, which is also true for
                             * a single knot.  The missing knot's u is zero,
                             * the nearest-knot select then picks it on a core
                             * faster than half the recorded one, and the
                             * divide below faults.  A divide error on the
                             * host stack cannot be dispatched (0x1AA), so this
                             * branch must never run with a zero knot - and the
                             * single-knot ratios below must stay reachable. */
                            u64 mid = (c->u_hi + c->u_lo) / 2u;
                            u64 ur = sm >= mid ? c->u_lo : c->u_hi;
                            u64 ar = sm >= mid ? c->a_lo : c->a_hi;

                            if (ur)
                                cr = (long long)((ar * sm + ur / 2u) / ur)
                                     - (long long)c->price_ref;
                            else
                                cr = (long long)ctx->tsc_credit;
                        } else if (c->knots & 2u) {
                            /* Base knot only.  The bit and the value are
                             * written together, but a zero divisor here is
                             * fatal, so keep the live credit instead. */
                            if (c->u_lo)
                                cr = (long long)((c->a_lo * sm + c->u_lo / 2u)
                                                 / c->u_lo)
                                     - (long long)c->price_ref;
                            else
                                cr = (long long)ctx->tsc_credit;
                        } else if (c->knots & 1u) {
                            /* Boost knot only. */
                            if (c->u_hi)
                                cr = (long long)((c->a_hi * sm + c->u_hi / 2u)
                                                 / c->u_hi)
                                     - (long long)c->price_ref;
                            else
                                cr = (long long)ctx->tsc_credit;
                        } else if (c->clk_ref) {
                            /* No knot at all (manual --hv-tune): scale the
                             * anchored round trip by the ratio. */
                            u64 rt = c->credit_ref + c->price_ref;
                            u64 sc = (rt * sm + c->clk_ref / 2u) / c->clk_ref;
                            cr = (long long)sc - (long long)c->price_ref;
                        } else {
                            cr = (long long)ctx->tsc_credit;
                        }
                        if (cr < 0) cr = 0;
                        if ((u64)cr > SVM_CAL_MAX) cr = (u64)SVM_CAL_MAX;
                        ctx->tsc_credit = (u64)cr;
                    }
                }
            }
        }
        if (leaf == 1u) regs[2] &= ~(1u << 31);          /* hide hypervisor */
        if (leaf == 0x80000001u) regs[2] &= ~(1u << 2);  /* hide SVM support */
        if (leaf == 0x8000000Au)                          /* no SVM features */
            regs[0] = regs[1] = regs[2] = regs[3] = 0;
        if (leaf >= 0x40000000u && leaf <= 0x4FFFFFFFu)  /* no HV leaves   */
            regs[0] = regs[1] = regs[2] = regs[3] = 0;

        ctx->cpuid_leaf = leaf;
        ctx->cpuid_rax = regs[0];
        ctx->cpuid_rbx = regs[1];
        ctx->cpuid_rcx = regs[2];
        ctx->cpuid_rdx = regs[3];
        ++ctx->cpuid_exits;

        /* Tail of the round trip: everything after the last instant the
         * assembly can charge to the guest clock (GPR restore, VMRUN,
         * hardware resume) plus whatever the guest executed before this
         * CPUID.  Tracked separately for user and kernel mode because the two
         * differ by a few hundred ticks - the kernel-side loop that the
         * driver itself runs has a heavier return path - and only the
         * user-mode figure is what an anti-cheat's timing check sees. */
        if (c && ctx->tsc_out && ctx->tsc_exit > ctx->tsc_out) {
            u64 d = ctx->tsc_exit - ctx->tsc_out;
            if (g->state.cpl != 0) {
                if (!c->tsc_tail || d < c->tsc_tail) c->tsc_tail = d;
            } else {
                if (!c->tsc_tail0 || d < c->tsc_tail0) c->tsc_tail0 = d;
            }
        }

        g->state.rax = regs[0];
        ctx->regs[SV_RBX] = regs[1];
        ctx->regs[SV_RCX] = regs[2];
        ctx->regs[SV_RDX] = regs[3];
        svm_resume_emulated(ctx, g, 2);         /* CPUID is 0F A2 */
        return 0;
    }

    case SVM_EXIT_MSR:
        return svm_exit_msr(ctx, g);

    case SVM_EXIT_VMMCALL:
        if ((u32)g->state.rax == SVM_VMMCALL_MAGIC) {
            c->state = SVM_CS_STOPPED;
            g_hv.mask &= ~(1ull << c->index);
            ++ctx->vmmcall_exits;
            /* VMMCALL is exactly three bytes (0F 01 D9), so the continuation
             * is unambiguous even on a CPU without NextRIP support. */
            return svm_devirt(ctx, g->state.rip + 3ull);
        }
        svm_inject_ud(g);
        return 0;

    case SVM_EXIT_VMRUN:
    case SVM_EXIT_VMLOAD:
    case SVM_EXIT_VMSAVE:
    case SVM_EXIT_STGI:
    case SVM_EXIT_CLGI:
    case SVM_EXIT_SKINIT:
        svm_inject_ud(g);
        return 0;

    case SVM_EXIT_SHUTDOWN:
        return svm_fatal(ctx, code);

    default:
        return svm_fatal(ctx, code);
    }
}

/* TSC compensation.  The guest clock is host TSC plus VMCB.TSC_OFFSET.  The
 * subtraction itself lives in the assembly loop (spoof_svm_asm.asm), because
 * the bracket has to cover the whole exit path: the register save/restore,
 * VMSAVE/VMLOAD and the C call are all time the guest spent outside guest
 * mode.  Measuring only from inside this handler left that stub on the guest's
 * clock, and it varies by hundreds of ticks with cache state - which is why the
 * same credit read -850 ticks from a user-mode probe and +150 from the
 * in-driver measurement on the same core.  What is left unmeasured now is the
 * hardware entry/resume latency plus one GPR restore, which tsc_credit covers.
 * The offset is recomputed before every VMRUN, so the guest sees the reduction
 * at the first RDTSC after the resumed instruction. */
static int svm_exit_live(SVM_CTX* ctx) {
    if (!ctx) return 1;
    return svm_exit_live_inner(ctx);
}

/* ---- live: per-CPU VMCB preparation ------------------------------------- */
/* Check the fields the first VMRUN will load.  Unlike the sandbox, a live
 * guest that resumes at the wrong RIP or with a stale stack is not a guest
 * fault: it is the host OS jumping into arbitrary code.  A mismatch is
 * reported as a failed launch and rolled back instead of taking a bugcheck.
 * Returns 0 when every check passes, otherwise the 1-based index of the first
 * failing check (published as SP_SVM_FAIL_VERIFY detail):
 *   1 gvmcb, 2 iopm, 3 msrpm, 4 asid, 5 np_enable, 6 cpuid-int,
 *   7 msr-int, 8 vmmcall-int, 9 rip, 10 rsp, 11 rax, 12 cr3, 13 efer.svme,
 *   14 rflags.if, 15 cpl, 16 cs.l */
static u32 svm_verify_live(const SVM_CPU* c, const SVM_CONTEXT* cap) {
    const SVM_VMCB* g = (const SVM_VMCB*)c->gvmcb_va;

    if (!g) return 1;
    if (g->control.iopm_base_pa != g_hv.iopm_pa) return 2;
    if (g->control.msrpm_base_pa != g_hv.msrpm_pa) return 3;
    if (g->control.guest_asid != 1u) return 4;
    if (g->control.np_enable != 0) return 5;
    if (!(g->control.intercept_misc1 & SVM_INTERCEPT_MISC1_CPUID)) return 6;
    if (!(g->control.intercept_misc1 & SVM_INTERCEPT_MISC1_MSR_PROT)) return 7;
    if (!(g->control.intercept_misc2 & SVM_INTERCEPT_MISC2_VMMCALL)) return 8;

    if (g->state.rip != cap->Rip) return 9;
    if (g->state.rsp != cap->Rsp) return 10;
    if (g->state.rax != cap->Rax) return 11;
    if (g->state.cr3 != svm_read_cr3()) return 12;
    if (!(g->state.efer & SVM_EFER_SVME)) return 13;
    if (!(g->state.rflags & 0x200u)) return 14;
    if (g->state.cpl != 0) return 15;
    if (!(g->state.cs_attrib & 0x0200u)) return 16;   /* L: 64-bit code */
    return 0;
}

static int svm_prepare_cpu(SVM_CPU* c, const SVM_CONTEXT* cap) {
    SVM_VMCB* g = (SVM_VMCB*)c->gvmcb_va;
    SVM_DTR gdt, idt;
    u64 vmcr = 0;
    int changed = 0;
    u32 stage;

    svm_zero(g, sizeof(SVM_VMCB));

    g->control.intercept_misc1 =
        SVM_INTERCEPT_MISC1_CPUID | SVM_INTERCEPT_MISC1_MSR_PROT |
        SVM_INTERCEPT_MISC1_SHUTDOWN;
    g->control.intercept_misc2 =
        SVM_INTERCEPT_MISC2_VMRUN | SVM_INTERCEPT_MISC2_VMMCALL |
        SVM_INTERCEPT_MISC2_VMLOAD | SVM_INTERCEPT_MISC2_VMSAVE |
        SVM_INTERCEPT_MISC2_STGI | SVM_INTERCEPT_MISC2_CLGI |
        SVM_INTERCEPT_MISC2_SKINIT;
    g->control.intercept_exception = 0;
    g->control.iopm_base_pa = g_hv.iopm_pa;
    g->control.msrpm_base_pa = g_hv.msrpm_pa;
    /* ASID: CPUID Fn8000_000A EAX reports NASID, which is 1 on this target
     * (features=0x...00000001), so only ASID 1 is legal.  Sharing one ASID
     * across processors is exactly what the live OS does with a shared CR3:
     * each core's INVLPG only affects its own TLB, and the OS already sends
     * TLB-shootdown IPIs when it remaps shared pages. */
    g->control.guest_asid = 1u;
    g->control.tlb_control = SVM_TLB_CONTROL_FLUSH_ALL;
    g->control.np_enable = 0;
    /* Compensation this processor has accumulated for time spent outside
     * guest mode; zero on a fresh launch, preserved across a prepare retry. */
    g->control.tsc_offset = 0ull - c->ctx.tsc_accum;
    c->ctx.tsc_credit = g_tsc_credit;
    /* The assembly loop brackets every exit itself; the timestamp of the exit
     * that has not happened yet is what tells it whether the clock is live. */
    c->ctx.tsc_exit = 0;
    c->ctx.tsc_out = 0;

    svm_read_gdt(&gdt);
    svm_read_idt(&idt);

    g->state.gdtr_base = gdt.base;
    g->state.gdtr_limit = gdt.limit;
    g->state.idtr_base = idt.base;
    g->state.idtr_limit = idt.limit;

    g->state.cs_selector = cap->SegCs;
    g->state.cs_attrib = svm_seg_attrib(cap->SegCs, gdt.base);
    g->state.cs_limit = svm_seg_limit(cap->SegCs, gdt.base);
    g->state.ss_selector = cap->SegSs;
    g->state.ss_attrib = svm_seg_attrib(cap->SegSs, gdt.base);
    g->state.ss_limit = svm_seg_limit(cap->SegSs, gdt.base);
    g->state.ds_selector = cap->SegDs;
    g->state.ds_attrib = svm_seg_attrib(cap->SegDs, gdt.base);
    g->state.ds_limit = svm_seg_limit(cap->SegDs, gdt.base);
    g->state.es_selector = cap->SegEs;
    g->state.es_attrib = svm_seg_attrib(cap->SegEs, gdt.base);
    g->state.es_limit = svm_seg_limit(cap->SegEs, gdt.base);

    g->state.cpl = 0;
    g->state.cr0 = svm_read_cr0();
    g->state.cr2 = svm_read_cr2();
    g->state.cr3 = svm_read_cr3();
    g->state.cr4 = svm_read_cr4();
    g->state.dr6 = svm_read_dr6();
    /* Store the architectural DR7 exactly as read.  Masking reserved bits by
     * hand clobbered DR7[10] (read-only one), which the VMCB consistency
     * checks and the guest's own debugging state expect to stay set. */
    g->state.dr7 = svm_read_dr7();
    g->state.g_pat = svm_read_pat();
    g->state.rflags = cap->EFlags;
    g->state.rip = cap->Rip;
    g->state.rsp = cap->Rsp;
    g->state.rax = cap->Rax;

    c->ctx.mode = SVM_MODE_LIVE;
    c->ctx.cpu_index = c->index;
    c->ctx.host_rsp = c->host_rsp;
    c->ctx.vmcb_pa = c->gvmcb_pa;
    c->ctx.host_vmcb_pa = c->hvmcb_pa;
    c->ctx.host_save_pa = c->hsave_pa;
    c->ctx.vmcb_va = c->gvmcb_va;
    c->ctx.guest_rip = cap->Rip;
    c->ctx.guest_rsp = cap->Rsp;
    c->ctx.guest_rflags = cap->EFlags;
    c->ctx.regs[SV_R15] = cap->R15;
    c->ctx.regs[SV_R14] = cap->R14;
    c->ctx.regs[SV_R13] = cap->R13;
    c->ctx.regs[SV_R12] = cap->R12;
    c->ctx.regs[SV_R11] = cap->R11;
    c->ctx.regs[SV_R10] = cap->R10;
    c->ctx.regs[SV_R9]  = cap->R9;
    c->ctx.regs[SV_R8]  = cap->R8;
    c->ctx.regs[SV_RDI] = cap->Rdi;
    c->ctx.regs[SV_RSI] = cap->Rsi;
    c->ctx.regs[SV_RBP] = cap->Rbp;
    c->ctx.regs[SV_RBX] = cap->Rbx;
    c->ctx.regs[SV_RDX] = cap->Rdx;
    c->ctx.regs[SV_RCX] = cap->Rcx;
    c->ctx.regs[SV_RAX] = cap->Rax;

    svm_cli();
    stage = svm_enable(c->hsave_pa, &vmcr, &changed);
    c->vmcr_orig = vmcr;
    c->vmcr_changed = (u32)(changed != 0);
    if (stage != SP_SVM_ST_OK) {
        u64 e = svm_read_msr(SVM_MSR_EFER);
        c->fail_code = SP_SVM_FAIL_ENABLE;
        c->fail_detail = stage;
        if (e & SVM_EFER_SVME)
            svm_write_msr(SVM_MSR_EFER, e & ~SVM_EFER_SVME);
        /* Drop any pointer published before the failure so the block can be
         * freed without leaving a stale VM_HSAVE_PA behind. */
        svm_write_msr(SVM_MSR_VM_HSAVE_PA, 0);
        if (c->vmcr_changed)
            svm_write_msr(SVM_MSR_VM_CR, c->vmcr_orig);
        svm_sti();
        return 0;
    }

    /* From here on the processor is enabled; remember that before the VMCB is
     * finalized so a failure below is undone by svm_cleanup_all, which can
     * re-pin, instead of leaving this core with EFER.SVME set. */
    c->prepared = 1;

    g->state.efer = svm_read_msr(SVM_MSR_EFER);
    svm_vmsave(c->gvmcb_pa);            /* hidden guest state             */

    /* Re-assert the resume point after the hidden-state save.  VMSAVE is
     * specified to store hidden state only, but these four fields are the
     * difference between resuming the captured thread and resuming the
     * hypervisor's own prepare frame, so they are written last.  IF is forced
     * on: the captured context is a PASSIVE thread and RtlCaptureContext has
     * already returned, so nothing depends on the CLI used to enable SVM. */
    g->state.rip = cap->Rip;
    g->state.rsp = cap->Rsp;
    g->state.rax = cap->Rax;
    g->state.rflags = cap->EFlags | 0x200u;

    svm_vmsave(c->hvmcb_pa);            /* hidden host state for exits    */
    {
        u32 v = svm_verify_live(c, cap);
        if (v) {
            /* prepared is already set: svm_cleanup_all re-pins and undoes the
             * enable on this processor instead of trusting a failed thread. */
            c->fail_code = SP_SVM_FAIL_VERIFY;
            c->fail_detail = v;
            svm_sti();
            return 0;
        }
    }
    c->ctx.nrips = g_hv.nrips;
    return 1;
}

/* ---- live: per-CPU thread ----------------------------------------------- */
static void __stdcall svm_cpu_thread(void* param) {
    SVM_CPU* c = (SVM_CPU*)param;
    SVM_CONTEXT cap;
    __declspec(align(16)) u64 xbuf[12];
    SVM_GAFF aff;
    u32 why = 0;
    int ok;

    if (!svm_pin(c->index, &aff, &why)) {
        c->fail_code = SP_SVM_FAIL_PIN;
        c->fail_detail = why;
        c->state = SVM_CS_FAILED;
        KeSetEvent(&c->ev_done, 0, 0);
        PsTerminateSystemThread(0);
        return;
    }

    RtlCaptureContext(&cap);

    /* Second pass: the processor has been virtualized and execution resumed
     * at the captured RIP.  Report success and let the thread go away; the
     * processor stays in guest mode. */
    if (c->state == SVM_CS_LAUNCH) {
        c->state = SVM_CS_RUNNING;
        KeSetEvent(&c->ev_done, 0, 0);
        PsTerminateSystemThread(0);
        return;
    }
    if (c->state == SVM_CS_FAILED) {
        KeSetEvent(&c->ev_done, 0, 0);
        PsTerminateSystemThread(0);
        return;
    }

    /* The C preparation must not disturb the volatile XMM registers: the
     * guest resumes at the captured RIP and expects them exactly as they were
     * when RtlCaptureContext ran. */
    svm_xmm_save(xbuf);
    ok = svm_prepare_cpu(c, &cap);
    svm_xmm_load(xbuf);

    if (!ok) {
        c->state = SVM_CS_FAILED;
        KeSetEvent(&c->ev_done, 0, 0);
        PsTerminateSystemThread(0);
        return;
    }

    c->state = SVM_CS_LAUNCH;
    svm_launch(&c->ctx);        /* does not return on success */

    c->state = SVM_CS_FAILED;
    KeSetEvent(&c->ev_done, 0, 0);
    PsTerminateSystemThread(0);
}

/* ---- live: aggregate result --------------------------------------------- */
static void svm_fill_live(SP_SVM_RESULT* out, u32 stage, u32 flags,
                          u64 feats, u64 vmcr, u64 efer, u64 cr3) {
    u32 i;
    u64 running = 0, comp = 0;

    svm_zero(out, sizeof *out);
    out->stage = stage;
    out->flags = flags;
    out->svm_features = feats;
    out->vm_cr = vmcr;
    out->host_efer = efer;
    out->host_cr3 = cr3;
    out->cpus_total = g_hv.cpus;
    out->cpu_mask = g_hv.mask;

    if (g_hv.cpu) {
        for (i = 0; i < (u32)g_hv.cpus; ++i) {
            SVM_CPU* c = &g_hv.cpu[i];
            if (g_hv.mask & (1ull << c->index)) ++running;
            out->exits += c->ctx.exits;
            out->cpuid_exits += c->ctx.cpuid_exits;
            out->hlt_exits += c->ctx.hlt_exits;
            out->msr_exits += c->ctx.msr_exits;
            out->exc_exits += c->ctx.exc_exits;
            out->vmmcall_exits += c->ctx.vmmcall_exits;
            if (c->ctx.cpuid_exits) {
                out->cpuid_leaf = c->ctx.cpuid_leaf;
                out->cpuid_rax = c->ctx.cpuid_rax;
                out->cpuid_rbx = c->ctx.cpuid_rbx;
                out->cpuid_rcx = c->ctx.cpuid_rcx;
                out->cpuid_rdx = c->ctx.cpuid_rdx;
            }
            comp += c->ctx.tsc_accum;
            if (i < SP_SVM_CPU_SLOTS) {
                out->cpu_index[i] = (u32)c->index;
                out->cpu_state[i] = (u32)c->state;
                out->cpu_fail[i] = c->fail_code |
                                   (c->fail_detail << 16);
                out->cpu_last_exit[i] = c->ctx.last_exit;
                out->cpu_credit[i] = c->ctx.tsc_credit;
                out->cpu_resid[i] = c->tsc_resid;
                out->cpu_clk[i] = c->clk_slow ? c->clk_slow : c->clk_last;
                out->cpu_meas[i] = c->tsc_meas;
                out->cpu_tgt[i] = c->native_cpuid;
                out->cpu_tail[i] = c->tsc_tail;
                out->cpu_tail0[i] = c->tsc_tail0;
                out->cpu_price[i] = c->price_ref;
                out->cpu_knots[i] = c->knots;
                out->cpu_u_hi[i] = c->u_hi;
                out->cpu_u_lo[i] = c->u_lo;
                out->cpu_a_hi[i] = c->a_hi;
                out->cpu_a_lo[i] = c->a_lo;
                if (c->state != SVM_CS_RUNNING) out->fail_mask |= 1ull << i;
            }
        }
    }
    out->cpus_running = running;
    out->cpus_failed = (g_hv.cpus >= running) ? (g_hv.cpus - running) : 0;

    /* Stealth telemetry: low half = per-exit TSC credit, high half = the
     * average number of cycles hidden per #VMEXIT (signed).  Zero when no
     * processor has run yet, so the tool can tell "not calibrated". */
    out->host_flags = g_hv.tsc_credit & 0xFFFFFFFFull;
    if (out->exits)
        out->host_flags |=
            (u64)(u32)((long long)comp / (long long)out->exits) << 32;

    out->cal_sweeps = (u64)g_cal_sweeps;
    out->cal_flags = (u64)(g_cal_auto ? 1u : 0u) |
                     (g_cal_handle ? 2u : 0u);
    {
        u32 i;
        for (i = 0; i < (u32)g_hv.cpus; ++i)
            if (g_hv.cpu[i].cal_locked) {
                out->cal_flags |= 4u;
                break;
            }
    }
}

/* ---- live: per-CPU teardown --------------------------------------------- */
/* Undo what svm_enable/svm_prepare_cpu did on one processor.  Must run while
 * still pinned to that processor: EFER, VM_CR and VM_HSAVE_PA are per-CPU, and
 * a migration between the pin and the writes would leave the target core in
 * the enabled state.  Safe both after a clean VMMCALL stop (SVME already
 * clear) and after a failed first launch. */
static int svm_restore_cpu(SVM_CPU* c) {
    SVM_GAFF aff;
    u32 why = 0;
    u64 e;

    if (!c->prepared) return 1;
    if (!svm_pin(c->index, &aff, &why)) return 0;

    e = svm_read_msr(SVM_MSR_EFER);
    if (e & SVM_EFER_SVME)
        svm_write_msr(SVM_MSR_EFER, e & ~SVM_EFER_SVME);
    /* Drop the now-stale host save pointer before the block can be freed. */
    svm_write_msr(SVM_MSR_VM_HSAVE_PA, 0);
    if (c->vmcr_changed)
        svm_write_msr(SVM_MSR_VM_CR, c->vmcr_orig);

    svm_unpin(&aff);
    c->prepared = 0;
    c->vmcr_changed = 0;
    return 1;
}

/* Restore every processor that was ever enabled.  Used after a failed or
 * partial start and as the last step of a normal stop. */
static u64 svm_cleanup_all(void) {
    u64 left = 0;
    u32 i;

    for (i = 0; i < g_hv.cpu_cap; ++i) {
        SVM_CPU* c = &g_hv.cpu[i];
        if (!c->prepared) continue;
        if (!svm_restore_cpu(c)) left |= (1ull << c->index);
    }
    return left;
}

static u64 svm_stop_internal(void) {
    u64 left = 0;
    u32 i;

    for (i = 0; i < g_hv.cpu_cap; ++i) {
        SVM_CPU* c = &g_hv.cpu[i];
        SVM_GAFF aff;
        u32 why = 0;
        if (!(g_hv.mask & (1ull << c->index))) continue;

        if (!svm_pin(c->index, &aff, &why)) {
            left |= (1ull << c->index);
            continue;
        }
        svm_vmmcall(SVM_VMMCALL_MAGIC);

        if (c->state != SVM_CS_STOPPED) {
            svm_unpin(&aff);
            left |= (1ull << c->index);
            continue;
        }
        g_hv.mask &= ~(1ull << c->index);
        /* Still pinned: clear SVME/HSAVE and restore VM_CR on this core. */
        {
            u64 e = svm_read_msr(SVM_MSR_EFER);
            if (e & SVM_EFER_SVME)
                svm_write_msr(SVM_MSR_EFER, e & ~SVM_EFER_SVME);
            svm_write_msr(SVM_MSR_VM_HSAVE_PA, 0);
            if (c->vmcr_changed)
                svm_write_msr(SVM_MSR_VM_CR, c->vmcr_orig);
            c->prepared = 0;
            c->vmcr_changed = 0;
        }
        svm_unpin(&aff);
    }
    return left;
}

/* ---- live: start --------------------------------------------------------- */
int svm_start(SP_SVM_RESULT* out) {
    SVM_PA lo, hi, bnd;
    u32 flags = 0, stage;
    u64 feats = 0, vmcr = 0, efer = 0, cr3;
    u64 active, total, moff, i;
    u32 slots = 0;
    u64 created = 0;

    if (!out) return 0;
    cr3 = svm_read_cr3();
    svm_fill_live(out, SP_SVM_ST_OK, 0, 0, 0, 0, cr3);

    if (KeGetCurrentIrql() != 0) {
        svm_fill_live(out, SP_SVM_ST_IRQL, 0, 0, 0, 0, cr3);
        return 0;
    }
    if (g_hv.active) {
        u32 aflags = 0;
        u64 afeats = 0, avmcr = 0, aefer = 0;
        svm_cached_caps(&aflags, &afeats, &avmcr, &aefer);
        svm_fill_live(out, SP_SVM_ST_ACTIVE, aflags | SP_SVM_F_LIVE, afeats,
                      avmcr, aefer, cr3);
        return 0;
    }

    stage = svm_caps(&flags, &feats, &vmcr, &efer);
    if (stage != SP_SVM_ST_OK) {
        svm_fill_live(out, stage, flags, feats, vmcr, efer, cr3);
        return 0;
    }
    if (flags & SP_SVM_F_SVME) {
        svm_fill_live(out, SP_SVM_ST_BUSY, flags, feats, vmcr, efer, cr3);
        return 0;
    }
    if (flags & SP_SVM_F_HYPERVISOR) {
        svm_fill_live(out, SP_SVM_ST_HYPERVISOR, flags, feats, vmcr, efer, cr3);
        return 0;
    }
    if ((flags & SP_SVM_F_SVMDIS) && (flags & SP_SVM_F_LOCK)) {
        svm_fill_live(out, SP_SVM_ST_SVMDIS, flags, feats, vmcr, efer, cr3);
        return 0;
    }

    /* Single processor group only: the live loop pins by group-relative
     * processor number and the aggregate mask is 64 bits wide.  A machine
     * with two groups whose total fits in 64 bits would otherwise leave the
     * second group unvirtualized. */
    {
        u32 total_proc = KeQueryActiveProcessorCountEx(0xFFFFu);
        u32 group_proc = KeQueryActiveProcessorCountEx(0);
        if (total_proc > SVM_CPU_MAX || total_proc != group_proc) {
            svm_fill_live(out, SP_SVM_ST_GROUP, flags, feats, vmcr, efer, cr3);
            return 0;
        }
    }

    active = KeQueryActiveProcessors();
    for (i = 0; i < SVM_CPU_MAX; ++i)
        if (active & (1ull << i)) ++slots;
    if (slots == 0) {
        svm_fill_live(out, SP_SVM_ST_GROUP, flags, feats, vmcr, efer, cr3);
        return 0;
    }

    /* There is no bare-metal measurement here: the native CPUID cost is taken
     * live by the exit handler (see the CPUID case), which is exact at any
     * clock.  A launch-time sample runs with the core in an idle P-state and
     * was the source of the 2.5x target error this replaces. */

    svm_zero(&g_hv, sizeof g_hv);
    g_hv.cpus = slots;
    g_hv.nrips = (u32)((feats >> 32) & 8u) ? 1u : 0u;   /* EDX[3] */
    g_hv.tsc_credit = g_tsc_credit;

    total = (u64)slots * SVM_LIVE_STRIDE + SVM_LIVE_SLACK +
            SVM_L_MSRPM_SIZE + SVM_L_IOPM_SIZE;

    lo.LowPart = 0; lo.HighPart = 0;
    hi.LowPart = 0xFFFFFFFFu; hi.HighPart = 0x7FFFFFFF;
    bnd.LowPart = 0; bnd.HighPart = 0;
    g_hv.block = MmAllocateContiguousMemorySpecifyCache(total, lo, hi, bnd,
                                                        1 /* MmCached */);
    if (!g_hv.block) {
        g_hv.cpus = 0;
        svm_fill_live(out, SP_SVM_ST_ALLOC, flags, feats, vmcr, efer, cr3);
        return 0;
    }
    g_hv.block_pa = MmGetPhysicalAddress(g_hv.block);
    if (!g_hv.block_pa) {
        MmFreeContiguousMemory(g_hv.block);
        g_hv.block = 0; g_hv.cpus = 0;
        svm_fill_live(out, SP_SVM_ST_ALLOC, flags, feats, vmcr, efer, cr3);
        return 0;
    }

    /* The MSRPM must be physically 8K aligned; the stride is a multiple of
     * 4K, so the only adjustment is one page when the block itself landed on
     * a 4K-but-not-8K boundary. */
    moff = (u64)slots * SVM_LIVE_STRIDE;
    if ((g_hv.block_pa + moff) & (SVM_L_MSRPM_SIZE - 1u)) moff += 0x1000u;
    g_hv.msrpm_pa = g_hv.block_pa + moff;
    g_hv.iopm_pa = g_hv.msrpm_pa + SVM_L_MSRPM_SIZE;

    svm_zero(g_hv.block, total);
    svm_msrpm_set((u8*)g_hv.block + moff, SVM_MSR_EFER, 1, 1);
    svm_msrpm_set((u8*)g_hv.block + moff, SVM_MSR_VM_CR, 1, 1);
    svm_msrpm_set((u8*)g_hv.block + moff, SVM_MSR_VM_HSAVE_PA, 1, 1);

    g_hv.cpu = (SVM_CPU*)ExAllocatePoolWithTag(0, (u64)slots * sizeof(SVM_CPU),
                                               SVM_POOL_TAG);
    if (!g_hv.cpu) {
        MmFreeContiguousMemory(g_hv.block);
        g_hv.block = 0; g_hv.cpus = 0;
        svm_fill_live(out, SP_SVM_ST_ALLOC, flags, feats, vmcr, efer, cr3);
        return 0;
    }
    svm_zero(g_hv.cpu, (u64)slots * sizeof(SVM_CPU));
    g_hv.cpu_cap = slots;
    g_hv.mask = 0;

    {
        u32 slot = 0;
        for (i = 0; i < SVM_CPU_MAX; ++i) {
            SVM_CPU* c;
            if (!(active & (1ull << i))) continue;
            c = &g_hv.cpu[slot++];
            c->index = i;
            c->state = SVM_CS_IDLE;
            c->gvmcb_pa = g_hv.block_pa + (u64)(slot - 1) * SVM_LIVE_STRIDE +
                          SVM_L_GVMCB;
            c->hvmcb_pa = c->gvmcb_pa + SVM_L_HVMCB;
            c->hsave_pa = c->gvmcb_pa + SVM_L_HSAVE;
            c->gvmcb_va = (u64)((u8*)g_hv.block +
                                (u64)(slot - 1) * SVM_LIVE_STRIDE + SVM_L_GVMCB);
            c->hvmcb_va = c->gvmcb_va + SVM_L_HVMCB;
            c->host_rsp = (u64)((u8*)g_hv.block +
                                (u64)(slot - 1) * SVM_LIVE_STRIDE +
                                SVM_LIVE_STRIDE);
            KeInitializeEvent(&c->ev_done, SVM_EVENT_NOTIFICATION, 0);
        }
    }

    /* Launch one thread per active processor. */
    for (i = 0; i < (u64)slots; ++i) {
        SVM_CPU* c = &g_hv.cpu[i];
        void* handle = 0;
        long status = PsCreateSystemThread(&handle, SVM_THREAD_ALL_ACCESS,
                                           0, 0, 0, svm_cpu_thread, c);
        if (status < 0) {
            c->fail_code = SP_SVM_FAIL_THREAD;
            c->fail_detail = (u32)status;
            c->state = SVM_CS_FAILED;
            KeSetEvent(&c->ev_done, 0, 0);
            continue;
        }
        c->thread_handle = (u64)handle;
        ++created;
    }

    /* Every created thread must signal; a thread that never ran is treated
     * as a machine-level failure because the block cannot be reclaimed while
     * an untracked thread might still launch it later. */
    for (i = 0; i < (u64)slots; ++i) {
        SVM_CPU* c = &g_hv.cpu[i];
        long long timeout = SVM_TIMEOUT_5S;
        long ws = KeWaitForSingleObject(&c->ev_done, SVM_WAIT_ANY,
                                        SVM_KERNEL_MODE, 0, &timeout);
        if (ws != 0) {
            svm_fill_live(out, SP_SVM_ST_TIMEOUT, flags, feats, vmcr, efer,
                          cr3);
            KeBugCheckEx(0xDEADC0DFull, ws, (u64)c->index, created, 0);
            return 0;    /* not reached */
        }
        if (c->thread_handle) {
            ZwClose((void*)c->thread_handle);
            c->thread_handle = 0;
        }
        if (c->state == SVM_CS_RUNNING)
            g_hv.mask |= (1ull << c->index);
    }

    if (g_hv.mask == 0) {
        u64 left;
        /* Publish first: the teardown below drops g_hv.cpu and g_hv.cpus, and
         * a start that failed on every processor is exactly the case where
         * the per-CPU reason matters. */
        svm_fill_live(out, SP_SVM_ST_PARTIAL, flags, feats, vmcr, efer, cr3);
        left = svm_cleanup_all();
        if (left) {
            /* A core could not be reached to undo its enable.  No guest is
             * running, but keep the block so a later --hv-stop can retry
             * instead of freeing memory a stale VM_HSAVE_PA still names. */
            g_hv.active = 1;
            out->stage = SP_SVM_ST_STOPFAIL;
            return 0;
        }
        ExFreePool(g_hv.cpu);
        MmFreeContiguousMemory(g_hv.block);
        g_hv.cpu = 0; g_hv.block = 0; g_hv.cpus = 0; g_hv.cpu_cap = 0;
        return 0;
    }

    /* If some processor failed, tear the successful ones back down. */
    {
        u64 want = 0;
        u32 i2;
        for (i2 = 0; i2 < slots; ++i2) want |= (1ull << g_hv.cpu[i2].index);
        if (g_hv.mask != want) {
            u64 left;
            svm_fill_live(out, SP_SVM_ST_PARTIAL, flags, feats, vmcr, efer,
                          cr3);
            left = svm_stop_internal();
            if (!left) left = svm_cleanup_all();
            if (left) {
                /* Partially virtualized: keep the block and let a later
                 * --hv-stop retry instead of freeing memory a guest still
                 * uses. */
                g_hv.active = 1;
                out->stage = SP_SVM_ST_STOPFAIL;
                return 0;
            }
            ExFreePool(g_hv.cpu);
            MmFreeContiguousMemory(g_hv.block);
            g_hv.cpu = 0; g_hv.block = 0; g_hv.cpus = 0; g_hv.cpu_cap = 0;
            g_hv.mask = 0;
            return 0;
        }
    }

    g_hv.active = 1;
    g_hv.cap_flags = flags;
    g_hv.cap_feats = feats;
    g_hv.cap_vmcr = vmcr;
    g_hv.cap_efer = efer;
    svm_fill_live(out, SP_SVM_ST_OK,
                  flags | SP_SVM_F_LIVE, feats, vmcr, efer, cr3);
    /* Now that every active processor runs in guest mode, hide the round trip
     * that the pre-launch measurement did not include.  The one-shot pass
     * gets the credits close; the background calibrator keeps them there as
     * the clock state and SMT load move. */
    svm_calibrate(3);
    (void)svm_cal_start();
    svm_fill_live(out, SP_SVM_ST_OK,
                  flags | SP_SVM_F_LIVE, feats, vmcr, efer,
                  svm_read_cr3());
    return 1;
}

/* ---- live: stop ---------------------------------------------------------- */
int svm_stop(SP_SVM_RESULT* out) {
    u64 left;

    if (!out) return 0;
    if (!g_hv.active) {
        /* Nothing to stop is a successful no-op: report the host caps so the
         * caller can still see the machine state. */
        u32 sflags = 0;
        u64 sfeats = 0, svmcr = 0, sefer = 0;
        (void)svm_caps(&sflags, &sfeats, &svmcr, &sefer);
        svm_fill_live(out, SP_SVM_ST_NOLIVE, sflags, sfeats, svmcr, sefer,
                      svm_read_cr3());
        return 1;
    }
    if (KeGetCurrentIrql() != 0) {
        svm_fill_live(out, SP_SVM_ST_IRQL, 0, 0, 0, 0, svm_read_cr3());
        return 0;
    }

    /* Take the calibrator out first: it walks g_hv.cpu and must not be in a
     * sweep while the processors are devirtualized and the block is freed. */
    if (!svm_cal_stop()) {
        u32 sflags = 0;
        u64 sfeats = 0, svmcr = 0, sefer = 0;
        svm_cached_caps(&sflags, &sfeats, &svmcr, &sefer);
        svm_fill_live(out, SP_SVM_ST_STOPFAIL, sflags | SP_SVM_F_LIVE,
                      sfeats, svmcr, sefer, svm_read_cr3());
        return 0;
    }

    left = svm_stop_internal();
    if (!left) left = svm_cleanup_all();
    if (left) {
        svm_fill_live(out, SP_SVM_ST_STOPFAIL, SP_SVM_F_LIVE, 0, 0, 0,
                      svm_read_cr3());
        return 0;
    }

    if (g_hv.cpu) { ExFreePool(g_hv.cpu); g_hv.cpu = 0; }
    if (g_hv.block) { MmFreeContiguousMemory(g_hv.block); g_hv.block = 0; }
    g_hv.active = 0;
    g_hv.cpus = 0;
    g_hv.cpu_cap = 0;

    {
        u32 sflags = 0;
        u64 sfeats = 0, svmcr = 0, sefer = 0;
        (void)svm_caps(&sflags, &sfeats, &svmcr, &sefer);
        svm_fill_live(out, SP_SVM_ST_OK, sflags | SP_SVM_F_STOPPED, sfeats,
                      svmcr, sefer, svm_read_cr3());
    }
    return 1;
}

/* ---- live: status -------------------------------------------------------- */
int svm_status(SP_SVM_RESULT* out) {
    u32 flags = 0;
    u64 feats = 0, vmcr = 0, efer = 0;

    if (!out) return 0;
    if (!g_hv.active) {
        /* "Nothing is virtualized" is a valid answer to a status query, not a
         * driver failure: report the readable host state instead of the
         * misleading stage=0xE2 + STATUS_UNSUCCESSFUL pair. */
        (void)svm_caps(&flags, &feats, &vmcr, &efer);
        svm_fill_live(out, SP_SVM_ST_NOLIVE, flags, feats, vmcr, efer,
                      svm_read_cr3());
        return 1;
    }

    svm_cached_caps(&flags, &feats, &vmcr, &efer);
    svm_fill_live(out, SP_SVM_ST_OK, flags | SP_SVM_F_LIVE, feats, vmcr, efer,
                  svm_read_cr3());
    return 1;
}

/* ---- live: stealth tuning ------------------------------------------------ */
/* The price of an intercepted CPUID, measured the way a timing check measures
 * it: this loop runs in guest mode while the hypervisor is live, so every
 * `cpuid` here traps and is charged exactly like the guest's own.  Two numbers
 * are returned: the minimum (an interrupt can only add time, so it is the
 * cleanest view of the path) and a robust mean - the mean of the samples
 * within one band of the minimum, which drops a preemption instead of letting
 * it drag the average by hundreds of ticks. */
#define SVM_BAND 200ll           /* samples above min+band are outliers      */

static void svm_sample_cpuid(u32 n, long long* mn, long long* avg) {
    long long best = 0, sum = 0;
    u64 t0, t1;
    u32 i, cnt = 0, in = 0, regs[4];

    for (i = 0; i < n; ++i) {
        long long d;

        t0 = __rdtsc();
        svm_cpuid(0, 0, regs);
        t1 = __rdtsc();
        d = (long long)(t1 - t0);
        if (d > -100000ll && d < 100000ll) {
            if (!cnt || d < best) best = d;
            ++cnt;
        }
    }
    if (!cnt) {
        if (mn) *mn = 0;
        if (avg) *avg = 0;
        return;
    }
    if (mn) *mn = best;

    if (!avg) return;
    /* Second pass over the same loop: only the samples inside the band are
     * averaged, and the band is known only after the minimum is. */
    for (i = 0; i < n; ++i) {
        long long d;

        t0 = __rdtsc();
        svm_cpuid(0, 0, regs);
        t1 = __rdtsc();
        d = (long long)(t1 - t0);
        if (d >= best && d <= best + SVM_BAND) {
            sum += d;
            ++in;
        }
    }
    *avg = in ? sum / (long long)in : best;
}

/* The timing gap is closed here, in a closed loop, because no formula can know
 * the two terms it has to cancel.  What the guest pays for a CPUID is
 *
 *     visible = entry + path - credit,
 *
 * where `entry` is the hardware VMRUN->trap latency, and it is a function of
 * the P-state, of SMT contention and of the part - hundreds of ticks of
 * variation that no constant follows.  The ring-0 servo below is the fallback:
 * it runs the RDTSC/CPUID/RDTSC pair from the calibration thread, compares it
 * with the native cost the handler measures on the same core, and moves the
 * credit by the miss (1:1).  It is not the authority, because ring 0 and ring 3
 * do not see the same exit cost - the same pair on the same core reads about
 * eighty ticks apart - so the CLI calibrates from ring 3, where a check's pair
 * is timed, applies the miss per processor and locks the core.  A locked core
 * is never measured here again; the exit handler re-derives its credit from
 * the fitted round trip and a clock sample taken on the same exit.
 *
 * Between verifications the 150 ms tick does nothing to a locked core; a full
 * sweep is the exception, not the routine. */
#define SVM_CAL_SWEEP   20u      /* clock samples between full verifications */

static int svm_cal_sweep_one(SVM_CPU* c, u32 samples) {
    u64 p;
    long long mn, avg;

    /* Same sample the exit handler uses, so clk_ref stays in one unit even if
     * this pass ever re-anchors an unlocked processor. */
    p = svm_eff_now();
    if (!p) return 0;
    c->clk_last = p;
    c->clk_slow = p;

    svm_sample_cpuid(samples, &mn, &avg);
    (void)mn;
    /* A negative average is not garbage: it is the credit exceeding the whole
     * round trip, i.e. the guest clock running backwards across the pair.  It
     * used to be thrown away as invalid, which is why an overshoot read as "no
     * measurement" and the servo never pulled the credit back down. */
    if (avg == 0 || avg >= 100000ll || avg <= -100000ll) return 1;

    c->tsc_meas = (u64)(avg > 0 ? avg : 0);
    if (c->native_cpuid)
        c->tsc_resid = (u64)(avg - (long long)c->native_cpuid);

    if (c->native_cpuid) {
        long long native = (long long)c->native_cpuid;
        long long err = avg - native;       /* >0: reads slow, hide more */

        if (err > 4 || err < -4) {
            long long cr = (long long)c->ctx.tsc_credit + err;

            if (cr < 0) cr = 0;
            if ((u64)cr > SVM_CAL_MAX) cr = (long long)SVM_CAL_MAX;
            c->ctx.tsc_credit = (u64)cr;
            c->credit_ref = (u64)cr;
            c->clk_ref = p;
            return 2;
        }
    }
    c->credit_ref = c->ctx.tsc_credit;
    c->clk_ref = p;
    return 1;
}

/* Fixed-point effective-frequency ratio, the exact P-state signal.  dMPERF is
 * P0-rate time and dAPERF is real core cycles, both counted only while the
 * core is in C0, so the quotient is P0/f_core.  Larger means a slower core, and
 * since every fixed-cycle path costs TSC/f_core ticks, the exit round trip is
 * exactly proportional to it.  Returns 0 when the counters did not advance
 * (gated window) or jumped backwards (the OS reset them between reads). */
#define SVM_U_ONE 65536ull
static u64 svm_eff_ratio(u64 m0, u64 a0, u64 m1, u64 a1) {
    u64 dm, da;

    if (m1 <= m0 || a1 <= a0) return 0;
    dm = m1 - m0;
    da = a1 - a0;
    if (dm > (1ull << 44) || da > (1ull << 44)) return 0;
    return (dm << 16) / da;
}

/* ~150 us of dependent work, run while pinned so the core stays in C0 and the
 * state cannot move during the window.  The multiply chain cannot be folded
 * away: each step feeds the next. */
static void svm_busy_window(void) {
    u64 t0 = __rdtsc();
    u64 x = 0x9E3779B97F4A7C15ull;

    while (__rdtsc() - t0 < 500000ull) {
        unsigned i;
        for (i = 0; i < 32; ++i)
            x = x * 6364136223846793005ull + 1442695040888963407ull;
    }
    if (!x) __rdtsc();              /* keep the chain live */
}

/* One anchor-quality sample: the counters are read around a short busy window,
 * so the result is the frequency the core is actually running at now. */
static u64 svm_eff_now(void) {
    u64 m0 = svm_read_msr(SVM_MSR_MPERF);
    u64 a0 = svm_read_msr(SVM_MSR_APERF);
    u64 m1, a1;

    svm_busy_window();
    m1 = svm_read_msr(SVM_MSR_MPERF);
    a1 = svm_read_msr(SVM_MSR_APERF);
    return svm_eff_ratio(m0, a0, m1, a1);
}

static void svm_calibrate(u32 rounds) {
    u32 round, i;

    if (!g_hv.active || !g_hv.cpu) return;

    for (round = 0; round < rounds; ++round) {
        int moved = 0;

        for (i = 0; i < (u32)g_hv.cpus; ++i) {
            SVM_CPU* c = &g_hv.cpu[i];
            SVM_GAFF aff;
            u32 why = 0;

            if (!(g_hv.mask & (1ull << c->index))) continue;
            if (!svm_pin(c->index, &aff, &why)) continue;
            if (svm_cal_sweep_one(c, 400) == 2) moved = 1;
            svm_unpin(&aff);
        }
        if (!moved) break;
    }

    /* Publish the average as the nominal credit: one number for --hv-status,
     * and a good starting point if the hypervisor is restarted this boot. */
    {
        u64 sum = 0;
        u32 n = 0;

        for (i = 0; i < (u32)g_hv.cpus; ++i)
            if (g_hv.mask & (1ull << g_hv.cpu[i].index)) {
                sum += g_hv.cpu[i].ctx.tsc_credit;
                ++n;
            }
        if (n) {
            g_tsc_credit = sum / n;
            g_hv.tsc_credit = g_tsc_credit;
        }
    }
}

/* ---- live: continuous calibration thread -------------------------------- */
/* The thread has two jobs, at very different costs:
 *
 *  - a light pass every 150 ms: pin to each processor and time svm_busy_ticks
 *    (a few microseconds of core work, no VM exits).  This is only the clock
 *    reference for --hv-status and the dead-band bookkeeping; it does not move
 *    the credit.
 *  - a verification every SVM_CAL_SWEEP passes (3 s): run the checker's own
 *    RDTSC/CPUID/RDTSC pair in guest mode and move the credit by the miss
 *    against the native cost of the instruction.  Every sample hides one round
 *    trip from the guest clock, so it is deliberately rare: 16 cores * 24
 *    samples every 3 s is ~0.01% of the guest's time, against ~0.5% for a
 *    100 ms CPUID sweep. */
#define SVM_CAL_SAMPLES 24u
static void __stdcall svm_cal_thread(void* param) {
    (void)param;

    for (;;) {
        u32 i, n = 0, verify;
        u64 sum = 0;
        long long wait;

        if (g_cal_quit) break;

        verify = ((u32)g_cal_tick % SVM_CAL_SWEEP) == 0;
        ++g_cal_tick;

        for (i = 0; i < (u32)g_hv.cpus; ++i) {
            SVM_CPU* c = &g_hv.cpu[i];
            SVM_GAFF aff;
            u32 why = 0;

            if (g_cal_quit) break;
            if (!(g_hv.mask & (1ull << c->index))) continue;
            /* Locked by the ring-3 loop: nothing here may touch it, and there
             * is no reason to pin the core either - the pin itself perturbs
             * the processor a check is timing. */
            if (c->cal_locked) continue;
            /* The pin, the clock sample and the CPUID sweep are all charged to
             * the guest clock, so they only happen on a verification tick (one
             * in SVM_CAL_SWEEP, i.e. every 3 s).  Between them the loop does
             * nothing to the processor at all: no pin, no sample, no rescale.
             * A locked credit is carried across P-states by the exit handler
             * from the APERF/MPERF ratio, so the calibrator only has to place
             * an unlocked processor once. */
            if (verify && svm_pin(c->index, &aff, &why)) {
                (void)svm_cal_sweep_one(c, SVM_CAL_SAMPLES);
                svm_unpin(&aff);
            }
            sum += c->ctx.tsc_credit;
            ++n;
        }
        if (n) {
            g_tsc_credit = sum / n;
            g_hv.tsc_credit = g_tsc_credit;
            if (verify) ++g_cal_sweeps;
        }

        if (g_cal_quit) break;
        wait = -1500000ll;              /* 150 ms, relative */
        if (KeWaitForSingleObject(&g_cal_stop, SVM_WAIT_ANY,
                                  SVM_KERNEL_MODE, 0, &wait) == 0) break;
    }
    KeSetEvent(&g_cal_done, 0, 0);
    PsTerminateSystemThread(0);
}

static int svm_cal_start(void) {
    void* handle = 0;
    long status;

    if (g_cal_handle) return 1;
    g_cal_quit = 0;
    g_cal_sweeps = 0;
    g_cal_tick = 0;
    KeInitializeEvent(&g_cal_stop, SVM_EVENT_NOTIFICATION, 0);
    KeInitializeEvent(&g_cal_done, SVM_EVENT_NOTIFICATION, 0);
    status = PsCreateSystemThread(&handle, SVM_THREAD_ALL_ACCESS, 0, 0, 0,
                                  svm_cal_thread, 0);
    if (status < 0) return 0;
    g_cal_handle = handle;
    g_cal_auto = 1;
    return 1;
}

/* Returns 1 when the thread is gone, 0 when it did not answer in 5 s.  On 0
 * the caller must keep the per-CPU block: the thread may still read it. */
static int svm_cal_stop(void) {
    long long timeout = SVM_TIMEOUT_5S;

    if (!g_cal_handle) { g_cal_auto = 0; return 1; }
    g_cal_quit = 1;
    KeSetEvent(&g_cal_stop, 0, 0);
    if (KeWaitForSingleObject(&g_cal_done, SVM_WAIT_ANY, SVM_KERNEL_MODE,
                              0, &timeout) != 0)
        return 0;
    ZwClose(g_cal_handle);
    g_cal_handle = 0;
    g_cal_auto = 0;
    return 1;
}

/* Set the number of hardware entry/exit cycles hidden per #VMEXIT.  The
 * handler cost is measured exactly; this credit covers the VMRUN/VMEXIT
 * latency that is invisible from inside the C handler.  Kept in a file-static
 * so it survives the g_hv reset in svm_start (calibrate once, restart live). */
int svm_tune(u32 credit, SP_SVM_RESULT* out) {
    u64 feats = 0, vmcr = 0, efer = 0;
    u32 flags = 0;

    if (!out) return 0;
    if (!g_hv.active) {
        (void)svm_caps(&flags, &feats, &vmcr, &efer);
        svm_fill_live(out, SP_SVM_ST_NOLIVE, flags, feats, vmcr, efer,
                      svm_read_cr3());
        return 0;
    }

    /* A manual credit is an experiment: stop the background controller so the
     * value under test stays put for the next probe.  The next --hv-start
     * re-creates it.  The wait is only legal at PASSIVE_LEVEL; a raised-IRQL
     * call leaves the controller in place and the manual value may be
     * overridden by the next sweep. */
    if (KeGetCurrentIrql() == 0)
        (void)svm_cal_stop();

    g_tsc_credit = (u64)credit;
    g_hv.tsc_credit = g_tsc_credit;
    if (g_hv.cpu) {
        u32 i;
        for (i = 0; i < (u32)g_hv.cpus; ++i)
            if (g_hv.mask & (1ull << g_hv.cpu[i].index)) {
                g_hv.cpu[i].ctx.tsc_credit = g_tsc_credit;
                /* The calibration thread is stopped above, so the manual value
                 * is what the guest sees until the next --hv-start recreates
                 * the controller. */
                /* Re-anchor so a later --hv-start scales from this value.  The
                 * fitted price is dropped: --hv-tune asks for this exact credit
                 * in this exact state, so the handler must not re-derive it
                 * from a round trip that belongs to a different fit. */
                g_hv.cpu[i].credit_ref = g_tsc_credit;
                g_hv.cpu[i].native_ref = g_hv.cpu[i].native_cpuid;
                g_hv.cpu[i].price_ref = 0;
                g_hv.cpu[i].knots = 0;   /* fit belongs to the old price */
                {
                    u64 g = svm_eff_now();
                    if (g) {
                        g_hv.cpu[i].clk_ref = g;
                        g_hv.cpu[i].clk_slow = g;
                        g_hv.cpu[i].clk_last = g;
                    }
                }
            }
    }
    svm_cached_caps(&flags, &feats, &vmcr, &efer);
    svm_fill_live(out, SP_SVM_ST_OK, flags | SP_SVM_F_LIVE, feats, vmcr, efer,
                  svm_read_cr3());
    return 1;
}

/* ---- live: manual calibration ------------------------------------------- */
/* Apply the corrections the CLI measured from ring 3.  The visible cost of an
 * intercepted CPUID is the hardware round trip minus the credit, so a caller
 * that times the check's own RDTSC/CPUID/RDTSC pair on a processor and knows
 * the native cost of the instruction can correct that processor by the miss
 * directly, without any model of the P-state.
 *
 * The caller stops the controller while it works and restarts it with the
 * empty "finished" request.  A core locked with that request keeps exactly the
 * value the caller fitted - no rescale, no verify - while an unlocked core is
 * still moved by the verification sweep.  Use --hv-tune when the value must
 * stand still even for an unlocked core.
 *
 * Pinning is only legal at PASSIVE_LEVEL; a raised-IRQL call applies the
 * corrections without a clock reference. */
int svm_credit(const SP_SVM_CREDIT* in, SP_SVM_RESULT* out) {
    u64 feats = 0, vmcr = 0, efer = 0;
    u32 flags = 0, i;

    if (!out) return 0;
    if (!g_hv.active || !g_hv.cpu) {
        (void)svm_caps(&flags, &feats, &vmcr, &efer);
        svm_fill_live(out, SP_SVM_ST_NOLIVE, flags, feats, vmcr, efer,
                      svm_read_cr3());
        return 0;
    }
    if (!in) {
        svm_cached_caps(&flags, &feats, &vmcr, &efer);
        svm_fill_live(out, SP_SVM_ST_OK, flags | SP_SVM_F_LIVE, feats, vmcr,
                      efer, svm_read_cr3());
        return 1;
    }

    if (KeGetCurrentIrql() == 0) {
        /* The calibrator must not move a credit between the CLI's sample and
         * this application: its verify pass moves every processor that is not
         * locked, which would silently undo the rounds that came before.  Stop
         * it once here (idempotent) and leave it down until the caller sends
         * the empty "finished" request, which restarts it. */
        (void)svm_cal_stop();
    }

    for (i = 0; i < (u32)g_hv.cpus; ++i) {
        SVM_CPU* c = &g_hv.cpu[i];
        long long nc;
        SVM_GAFF aff;
        u32 why = 0;

        if (c->index >= SP_SVM_CPU_SLOTS) continue;
        if (!(in->mask & (1ull << c->index))) continue;
        if (!(g_hv.mask & (1ull << c->index))) continue;

        /* A correction is relative to what the processor is doing right now,
         * i.e. to the live credit (the handler rewrites it on every exit with
         * the current scaled value) - not to the anchor, which is in the units
         * of the P-state the anchor was taken in.  The CLI samples right after
         * heating the core, so its miss is in the same units as the live
         * credit. */
        nc = (long long)c->ctx.tsc_credit +
             (long long)in->delta[c->index];
        if (nc < 0) nc = 0;
        if ((u64)nc > SVM_CAL_MAX) nc = (long long)SVM_CAL_MAX;

        if (KeGetCurrentIrql() == 0 && svm_pin(c->index, &aff, &why)) {
            long long d = (long long)in->delta[c->index];
            /* The live credit is what the last exit actually applied (already
             * carried to the state by the handler), so a miss measured in that
             * state is added to it directly.  Re-anchoring is allowed only when
             * the caller moves the processor or it has never been anchored. */
            if (d || !c->clk_ref || !c->price_ref) {
                if (!c->price_ref && in->price[c->index] > 0)
                    c->knots = 0;   /* a new fit starts, old knots are dead */
                c->ctx.tsc_credit = (u64)nc;
                c->credit_ref = (u64)nc;
                c->native_ref = c->native_cpuid;
                if (in->price[c->index] > 0)
                    c->price_ref = (u64)in->price[c->index];
            } else {
                c->ctx.tsc_credit = (u64)nc;
            }

            /* A knot records the round trip the price was actually produced
             * by: A = live_credit + med, and since med = price + delta this is
             * nc + price.  The effective-frequency ratio is sampled on the
             * pinned processor right now, so the pair (u, A) belongs to the
             * state the price was measured in.  Two of them make A(u) an affine
             * line, which is what the exit path really is (a fixed number of
             * core cycles plus a frequency-independent real-time part); a
             * single ratio misses that constant and overshoots the far state by
             * ~110 ticks. */
            /* Knot bookkeeping.  One record per P-state per fit: a second
             * record would overwrite the state with whatever the core drifted
             * into (the base round often measures a core that is still at
             * boost), and a pair measured in the same state makes the affine
             * fit degenerate.  A record is accepted only when the window was
             * stable - the raw last sample agrees with the window average -
             * and the state is on the expected side of the other knot. */
            if (in->knot[c->index] && in->price[c->index] > 0) {
                u64 u = c->clk_slow ? c->clk_slow : svm_eff_now();
                u64 raw = c->u_last ? c->u_last : u;
                u64 du = u > raw ? u - raw : raw - u;

                if (u && du <= 2500u) {
                    u64 A = (u64)(nc + (long long)in->price[c->index]);
                    u32 kind = (u32)in->knot[c->index];

                    /* A knot is only a good one at the extreme of the state it
                     * names: the boost sample must be the fastest clock seen
                     * (lowest u) and the base sample the slowest (highest u).
                     * A sample taken while the core was still ramping lies off
                     * the line and tilts it by tens of ticks, so a later, more
                     * extreme sample replaces it.  The base sample additionally
                     * has to be far enough from the boost knot to be the idle
                     * state rather than an in-between P-state (the 55597 sample
                     * that put cpu8 at 138): 9000 u units below the idle range
                     * and 1500 below an already-recorded base knot never
                     * qualify. */
                    if (kind == 1u && (!(c->knots & 1u) || u + 1500u < c->u_hi) &&
                        (!(c->knots & 2u) || u + 9000u < c->u_lo)) {
                        c->u_hi = u;
                        c->a_hi = A;
                        c->knots |= 1u;
                        /* Fallback anchor until the second knot exists. */
                        c->clk_ref = u;
                    } else if ((kind == 2u || kind == 3u) &&
                               (!(c->knots & 2u) || kind == 3u ||
                                u > c->u_lo + 1500u) &&
                               (!(c->knots & 1u) || u > c->u_hi + 9000u)) {
                        /* kind 3 replaces the base knot even at the same u: if
                         * the first sample was taken while the core was still
                         * ramping, its A is tens of ticks off and the affine
                         * line holds the wrong price at exactly the state the
                         * fit is meant to pin.  The species check (u clearly
                         * below the boost knot) still applies. */
                        c->u_lo = u;
                        c->a_lo = A;
                        c->knots |= 2u;
                    }
                }
            }
            if (in->lock) c->cal_locked = 1;
            svm_unpin(&aff);
        } else {
            c->ctx.tsc_credit = (u64)nc;
            if (in->lock) c->cal_locked = 1;
        }
    }

    if (KeGetCurrentIrql() == 0 && !in->mask) {
        /* Empty request = calibration finished.  `lock` carries the verdict:
         * on success the corrections are marked locked, on failure the mark is
         * dropped so the background servo owns the processors again. */
        if (!in->lock) {
            for (i = 0; i < (u32)g_hv.cpus; ++i)
                g_hv.cpu[i].cal_locked = 0;
        }
        (void)svm_cal_start();
    }

    svm_cached_caps(&flags, &feats, &vmcr, &efer);
    svm_fill_live(out, SP_SVM_ST_OK, flags | SP_SVM_F_LIVE, feats, vmcr, efer,
                  svm_read_cr3());
    return 1;
}
