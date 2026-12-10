/* spoof_svm.h - AMD SVM (Secure Virtual Machine) definitions for RRSpoof.
 *
 * The layout below is the architectural VMCB layout, not an OS structure:
 * control area 0x000..0x3FF, state-save area 0x400..0x697.  Offsets and
 * intercept bit numbers are taken from the AMD64 APM and cross-checked against
 * SimpleSvm (tandasat, MIT), Linux KVM's svm.h and the KVM init_vmcb state.
 *
 * Stage B1 only runs a sandbox guest (cpuid; hlt) to prove that EFER.SVME,
 * VM_HSAVE_PA, VMCB state and the #VMEXIT path are correct on this CPU.  The
 * full Windows virtualization (per-CPU VMCB, NPT, intercepts) is built on top
 * of the same primitives.
 *
 * Segment attribute encoding is the VMCB one, not the descriptor one: type
 * bits 0-3, S bit 4, DPL bits 5-6, P bit 7, AVL bit 8, L bit 9, D/B bit 10,
 * G bit 11.  There is no limit[19:16] field here; the limit is the separate
 * 32-bit value.  A flat 32-bit code segment is therefore 0x0C9B and a flat
 * data segment 0x0C93 (G=1, D/B=1, P=1, S=1), not 0xC09B/0xC093.
 */
#ifndef SPOOF_SVM_H
#define SPOOF_SVM_H

#include "../spoof_proto.h"

#ifndef SP_TYPES
#define SP_TYPES
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
#endif

/* SVM-related MSRs. */
#define SVM_MSR_VM_CR          0xC0010114u
#define SVM_MSR_VM_HSAVE_PA    0xC0010117u
#define SVM_MSR_EFER           0xC0000080u
#define SVM_MSR_PAT            0x00000277u
/* Effective-frequency counters (AMD Family 17h).  MPERF counts at the P0
 * (nominal/TSC) rate, APERF at the core's real clock, both only while the core
 * is in C0, so dMPERF/dAPERF = P0/f_core.  That is the exact 1/f factor every
 * fixed-cycle exit-path cost scales with - no timing loop, no quantisation. */
#define SVM_MSR_MPERF          0x000000E7u
#define SVM_MSR_APERF          0x000000E8u

#define SVM_VM_CR_SVMDIS       (1ull << 4)
#define SVM_VM_CR_LOCK         (1ull << 3)
#define SVM_EFER_LME           (1ull << 8)
#define SVM_EFER_LMA           (1ull << 10)
#define SVM_EFER_SVME          (1ull << 12)

/* Intercept vectors, control area.  Vector 1 (CR) is 16+16 bits at 0x000,
 * vector 2 (DR) at 0x004, exceptions at 0x008, misc1 at 0x00C, misc2 at 0x010.
 * Misc1 bit numbers are the enum from Linux KVM's svm.h (word3 starts at 96). */
#define SVM_INTERCEPT_MISC1_INTR       (1u << 0)
#define SVM_INTERCEPT_MISC1_NMI        (1u << 1)
#define SVM_INTERCEPT_MISC1_SMI        (1u << 2)
#define SVM_INTERCEPT_MISC1_INIT       (1u << 3)
#define SVM_INTERCEPT_MISC1_VINTR      (1u << 4)
#define SVM_INTERCEPT_MISC1_INVD       (1u << 22)
#define SVM_INTERCEPT_MISC1_CPUID      (1u << 18)
#define SVM_INTERCEPT_MISC1_HLT        (1u << 24)
/* Word 3 bit 27.  Bit 26 is INVLPGA; the two are easy to transpose and an
 * IOIO bit set one position low would leave port I/O uninstrumented. */
#define SVM_INTERCEPT_MISC1_IOIO       (1u << 27)
#define SVM_INTERCEPT_MISC1_MSR_PROT   (1u << 28)
#define SVM_INTERCEPT_MISC1_TASK_SWITCH (1u << 29)
#define SVM_INTERCEPT_MISC1_SHUTDOWN   (1u << 31)
#define SVM_INTERCEPT_MISC2_VMRUN      (1u << 0)
#define SVM_INTERCEPT_MISC2_VMMCALL    (1u << 1)
#define SVM_INTERCEPT_MISC2_VMLOAD     (1u << 2)
#define SVM_INTERCEPT_MISC2_VMSAVE     (1u << 3)
#define SVM_INTERCEPT_MISC2_STGI       (1u << 4)
#define SVM_INTERCEPT_MISC2_CLGI       (1u << 5)
#define SVM_INTERCEPT_MISC2_SKINIT     (1u << 6)
#define SVM_INTERCEPT_MISC2_WBINVD     (1u << 9)

#define SVM_NP_ENABLE                  (1ull << 0)
#define SVM_TLB_CONTROL_FLUSH_ALL      1u

/* VMCB segment attribute values for the flat 32-bit sandbox guest. */
#define SVM_SEG_CODE_32      0x0C9Bu   /* type 0xB, S, P, D/B, G */
#define SVM_SEG_DATA_32      0x0C93u   /* type 0x3, S, P, D/B, G */
#define SVM_SEG_TR_16        0x0083u   /* type 0x3 busy TSS16, P */
#define SVM_SEG_LDTR_16      0x0082u   /* type 0x2 LDT, P         */

/* Default PAT after reset (PA4..PA0 = WB, WT, UC-, UC, WB). */
#define SVM_PAT_DEFAULT      0x0007040600070406ull

/* #VMEXIT codes used by the B1 handler. */
#define SVM_EXIT_EXCEPTION_DE   0x0040u
#define SVM_EXIT_EXCEPTION_DB   0x0041u
#define SVM_EXIT_EXCEPTION_NMI  0x0042u
#define SVM_EXIT_EXCEPTION_UD   0x0046u
#define SVM_EXIT_EXCEPTION_DF   0x0048u
#define SVM_EXIT_EXCEPTION_GP   0x004Du
#define SVM_EXIT_EXCEPTION_PF   0x004Eu
#define SVM_EXIT_INTR           0x0060u
#define SVM_EXIT_NMI            0x0061u
#define SVM_EXIT_SMI            0x0062u
#define SVM_EXIT_INIT           0x0063u
#define SVM_EXIT_VINTR          0x0064u
#define SVM_EXIT_CPUID          0x0072u
#define SVM_EXIT_HLT            0x0078u
#define SVM_EXIT_IOIO           0x007Bu
#define SVM_EXIT_MSR            0x007Cu
#define SVM_EXIT_TASK_SWITCH    0x007Du
#define SVM_EXIT_SHUTDOWN       0x007Fu
#define SVM_EXIT_VMRUN          0x0080u
#define SVM_EXIT_VMMCALL        0x0081u
#define SVM_EXIT_VMLOAD         0x0082u
#define SVM_EXIT_VMSAVE         0x0083u
#define SVM_EXIT_STGI           0x0084u
#define SVM_EXIT_CLGI           0x0085u
#define SVM_EXIT_SKINIT         0x0086u
#define SVM_EXIT_INVLPGA        0x0087u
#define SVM_EXIT_INVALID        0xFFFFFFFFFFFFFFFFull

/* Magic hypercall number carried in RAX across the VMMCALL intercept.  The
 * stop thread pins itself to the target processor, executes VMMCALL, and the
 * handler recognizes this value and devirtualizes the processor. */
#define SVM_VMMCALL_MAGIC       0x53534D56u   /* 'VMSS' */
#define SVM_CPU_MAX             64u

#pragma pack(push, 1)

typedef struct {
    u16 intercept_cr_read;          /* 0x000 */
    u16 intercept_cr_write;         /* 0x002 */
    u16 intercept_dr_read;          /* 0x004 */
    u16 intercept_dr_write;         /* 0x006 */
    u32 intercept_exception;        /* 0x008 */
    u32 intercept_misc1;            /* 0x00C */
    u32 intercept_misc2;            /* 0x010 */
    u8  reserved0[0x03C - 0x014];   /* 0x014 */
    u16 pause_filter_threshold;     /* 0x03C */
    u16 pause_filter_count;         /* 0x03E */
    u64 iopm_base_pa;               /* 0x040 */
    u64 msrpm_base_pa;              /* 0x048 */
    u64 tsc_offset;                 /* 0x050 */
    u32 guest_asid;                 /* 0x058 */
    u32 tlb_control;                /* 0x05C */
    u64 v_intr;                     /* 0x060 */
    u64 interrupt_shadow;           /* 0x068 */
    u64 exit_code;                  /* 0x070 */
    u64 exit_info1;                 /* 0x078 */
    u64 exit_info2;                 /* 0x080 */
    u64 exit_int_info;              /* 0x088 */
    u64 np_enable;                  /* 0x090 */
    u64 avic_apic_bar;              /* 0x098 */
    u64 guest_pa_ghcb;              /* 0x0A0 */
    u64 event_inj;                  /* 0x0A8 */
    u64 n_cr3;                      /* 0x0B0 */
    u64 lbr_virt_enable;            /* 0x0B8 */
    u64 vmcb_clean;                 /* 0x0C0 */
    u64 n_rip;                      /* 0x0C8 */
    u8  num_bytes_fetched;          /* 0x0D0 */
    u8  guest_instruction_bytes[15];/* 0x0D1 */
    u64 avic_apic_backing;          /* 0x0E0 */
    u64 reserved1;                  /* 0x0E8 */
    u64 avic_logical_table;         /* 0x0F0 */
    u64 avic_physical_table;        /* 0x0F8 */
    u64 reserved2;                  /* 0x100 */
    u64 vmcb_save_state_ptr;        /* 0x108 */
    u8  reserved3[0x400 - 0x110];   /* 0x110 */
} SVM_VMCB_CONTROL;

typedef struct {
    u16 es_selector;                /* 0x000 */
    u16 es_attrib;                  /* 0x002 */
    u32 es_limit;                   /* 0x004 */
    u64 es_base;                    /* 0x008 */
    u16 cs_selector;                /* 0x010 */
    u16 cs_attrib;                  /* 0x012 */
    u32 cs_limit;                   /* 0x014 */
    u64 cs_base;                    /* 0x018 */
    u16 ss_selector;                /* 0x020 */
    u16 ss_attrib;                  /* 0x022 */
    u32 ss_limit;                   /* 0x024 */
    u64 ss_base;                    /* 0x028 */
    u16 ds_selector;                /* 0x030 */
    u16 ds_attrib;                  /* 0x032 */
    u32 ds_limit;                   /* 0x034 */
    u64 ds_base;                    /* 0x038 */
    u16 fs_selector;                /* 0x040 */
    u16 fs_attrib;                  /* 0x042 */
    u32 fs_limit;                   /* 0x044 */
    u64 fs_base;                    /* 0x048 */
    u16 gs_selector;                /* 0x050 */
    u16 gs_attrib;                  /* 0x052 */
    u32 gs_limit;                   /* 0x054 */
    u64 gs_base;                    /* 0x058 */
    u16 gdtr_selector;              /* 0x060 */
    u16 gdtr_attrib;                /* 0x062 */
    u32 gdtr_limit;                 /* 0x064 */
    u64 gdtr_base;                  /* 0x068 */
    u16 ldtr_selector;              /* 0x070 */
    u16 ldtr_attrib;                /* 0x072 */
    u32 ldtr_limit;                 /* 0x074 */
    u64 ldtr_base;                  /* 0x078 */
    u16 idtr_selector;              /* 0x080 */
    u16 idtr_attrib;                /* 0x082 */
    u32 idtr_limit;                 /* 0x084 */
    u64 idtr_base;                  /* 0x088 */
    u16 tr_selector;                /* 0x090 */
    u16 tr_attrib;                  /* 0x092 */
    u32 tr_limit;                   /* 0x094 */
    u64 tr_base;                    /* 0x098 */
    u8  reserved0[0x0CB - 0x0A0];   /* 0x0A0, includes VMPL at 0x0CA */
    u8  cpl;                        /* 0x0CB */
    u32 reserved1;                  /* 0x0CC */
    u64 efer;                       /* 0x0D0 */
    u8  reserved2[0x148 - 0x0D8];   /* 0x0D8 */
    u64 cr4;                        /* 0x148 */
    u64 cr3;                        /* 0x150 */
    u64 cr0;                        /* 0x158 */
    u64 dr7;                        /* 0x160 */
    u64 dr6;                        /* 0x168 */
    u64 rflags;                     /* 0x170 */
    u64 rip;                        /* 0x178 */
    u8  reserved3[0x1D8 - 0x180];   /* 0x180 */
    u64 rsp;                        /* 0x1D8 */
    u8  reserved4[0x1F8 - 0x1E0];   /* 0x1E0 */
    u64 rax;                        /* 0x1F8 */
    u64 star;                       /* 0x200 */
    u64 lstar;                      /* 0x208 */
    u64 cstar;                      /* 0x210 */
    u64 sfmask;                     /* 0x218 */
    u64 kernel_gs_base;             /* 0x220 */
    u64 sysenter_cs;                /* 0x228 */
    u64 sysenter_esp;               /* 0x230 */
    u64 sysenter_eip;               /* 0x238 */
    u64 cr2;                        /* 0x240 */
    u8  reserved5[0x268 - 0x248];   /* 0x248 */
    u64 g_pat;                      /* 0x268 */
    u64 dbg_ctl;                    /* 0x270 */
    u64 br_from;                    /* 0x278 */
    u64 br_to;                      /* 0x280 */
    u64 last_excp_from;             /* 0x288 */
    u64 last_excp_to;               /* 0x290 */
} SVM_VMCB_STATE;

typedef struct {
    SVM_VMCB_CONTROL control;       /* 0x000 */
    SVM_VMCB_STATE   state;         /* 0x400 */
    u8 reserved[0x1000 - 0x400 - 0x298];
} SVM_VMCB;

#pragma pack(pop)

/* Guest GPR block saved by the assembly loop.  VMRUN only loads RAX, RSP and
 * RIP from the VMCB; every other GPR belongs to the guest while it runs and is
 * captured here before the C handler touches it. */
#define SV_R15  0
#define SV_R14  1
#define SV_R13  2
#define SV_R12  3
#define SV_R11  4
#define SV_R10  5
#define SV_R9   6
#define SV_R8   7
#define SV_RDI  8
#define SV_RSI  9
#define SV_RBP  10
#define SV_RBX  11
#define SV_RDX  12
#define SV_RCX  13
#define SV_RAX  14
#define SV_REG_COUNT 15

/* Host-side context shared with spoof_svm_asm.asm.  Offsets are fixed: the
 * assembly uses the constants at the top of that file. */
typedef struct {
    u64 vmcb_pa;                    /* 0x00 guest VMCB physical address */
    u64 host_vmcb_pa;               /* 0x08 host VMCB physical address  */
    u64 host_save_pa;               /* 0x10 VM_HSAVE_PA                 */
    u64 exits;                      /* 0x18 */
    u64 last_exit;                  /* 0x20 */
    u64 stop;                       /* 0x28 */
    u64 cpuid_leaf;                 /* 0x30 */
    u64 cpuid_rax;                  /* 0x38 */
    u64 cpuid_rbx;                  /* 0x40 */
    u64 cpuid_rcx;                  /* 0x48 */
    u64 cpuid_rdx;                  /* 0x50 */
    u64 hlt_exits;                  /* 0x58 */
    u64 msr_exits;                  /* 0x60 */
    u64 exc_exits;                  /* 0x68 */
    u64 invalid;                    /* 0x70 */
    u64 host_cr3;                   /* 0x78 */
    u64 host_efer;                  /* 0x80 */
    u64 vmcb_va;                    /* 0x88 */
    u64 host_flags;                 /* 0x90 */
    u64 regs[SV_REG_COUNT];         /* 0x98 .. 0x10F */
    u64 next_rip;                   /* 0x110 */
    u64 guest_rip;                  /* 0x118 */
    u64 guest_rsp;                  /* 0x120 */
    u64 cpuid_exits;                /* 0x128 */
    /* B2.1 live fields.  The B1 sandbox uses the prefix above unchanged. */
    u64 host_rsp;                   /* 0x130 host stack top for svm_launch  */
    u64 mode;                       /* 0x138 SVM_MODE_*                     */
    u64 cpu_index;                  /* 0x140                                */
    u64 vmmcall_exits;              /* 0x148                                */
    u64 msr_reads;                  /* 0x150                                */
    u64 msr_writes;                 /* 0x158                                */
    u64 guest_rflags;               /* 0x160 restored on the stop path      */
    u64 nrips;                      /* 0x168 CPUID 8000_000A EDX[3]         */
    u64 reserved1;                  /* 0x170                                */
    /* TSC accounting lives in the context, not in SVM_CPU, because the
     * assembly loop updates it: the bracket that decides what the guest clock
     * loses has to start at the first instruction after VMEXIT and end at the
     * last one before VMRUN.  Anything measured only from inside the C handler
     * leaves the whole register/VMSAVE/VMLOAD stub unaccounted for, and that
     * part varies with cache state by hundreds of ticks. */
    u64 tsc_exit;                   /* 0x178 host TSC right after VMEXIT     */
    u64 tsc_out;                    /* 0x180 host TSC right before VMRUN     */
    u64 tsc_accum;                  /* 0x188 cycles hidden from the guest    */
    u64 tsc_credit;                 /* 0x190 extra hidden per exit           */
    u64 tsc_out_prev;               /* 0x198 reserved (former span anchor)   */
    u64 tsc_spanmin;                /* 0x1A0 reserved (former span anchor)   */
} SVM_CTX;                          /* 0x1A8 */

#define SVM_MODE_SANDBOX 0ull
#define SVM_MODE_LIVE    1ull

/* Per-processor state shared between svm_start/svm_stop and the live exit
 * handler.  Allocated from non-paged pool; the embedded SVM_CTX is what the
 * assembly loop sees. */
#define SVM_CS_IDLE     0u
#define SVM_CS_LAUNCH   1u              /* launch in progress, not yet guest  */
#define SVM_CS_RUNNING  2u              /* processor is virtualized            */
#define SVM_CS_FAILED   3u              /* launch failed; devirtualized        */
#define SVM_CS_STOPPED  4u              /* VMMCALL stop completed              */

/* KEVENT placeholder.  The real object is 0x18 bytes on x64 and is only ever
 * touched by KeInitializeEvent/KeSetEvent/KeWaitForSingleObject. */
typedef struct { u64 opaque[4]; } SVM_EVENT;

typedef struct {
    volatile u64 index;
    volatile u64 state;             /* SVM_CS_*                              */
    u64 gvmcb_pa;
    u64 hvmcb_pa;
    u64 hsave_pa;
    u64 gvmcb_va;
    u64 hvmcb_va;
    u64 host_rsp;
    u64 thread_handle;
    u64 host_cr3;
    u64 vmcr_orig;
    u64 tsc_resid;                  /* last measured residual (signed)     */
    u64 tsc_meas;                   /* last guest-visible CPUID cost       */
    u64 tsc_tail;                   /* min tail, user-mode CPUID exits     */
    u64 tsc_tail0;                  /* min tail, kernel-mode CPUID exits   */
    u64 native_cpuid;               /* native CPUID cost, measured in ring 0
                                     * inside the exit handler (smoothed)  */
    u64 clk_ref;                    /* per-exit clock sample when the ring-3
                                     * loop fitted this credit: SVM_CLK_SHORT
                                     * cycles, harness-cancelled             */
    u64 credit_ref;                 /* credit at clk_ref / price_ref         */
    u64 clk_last;                   /* last clock sample measured            */
    u64 price_ref;                  /* guest-visible price that credit gives
                                     * at clk_ref: the handler keeps this
                                     * price across P-states by scaling
                                     * (credit_ref + price_ref) with the
                                     * clock, then subtracting it again      */
    u64 native_ref;                 /* native_cpuid at the moment the
                                     * ring-3 loop fitted credit_ref (status
                                     * only: it does not drive the credit)   */
    u64 clk_slow;                   /* smoothed per-exit effective-frequency
                                     * ratio (fixed point, 65536 = base)     */
    u64 aperf_last;                 /* APERF at the previous CPUID exit      */
    u64 mperf_last;                 /* MPERF at the previous CPUID exit      */
    u64 u_hi, a_hi;                 /* boost knot: ratio, round trip (ticks) */
    u64 u_lo, a_lo;                 /* base knot:  ratio, round trip (ticks) */
    u64 u_last;                     /* raw ratio of the last leaf-0 exit    */
    u32 knots;                      /* bit0 u_hi/a_hi, bit1 u_lo/a_lo valid  */
    u32 vmcr_changed;
    u32 prepared;                   /* svm_enable ran on this processor     */
    u32 cal_locked;                 /* credit came from user-mode timing:
                                     * rescale only, never re-anchor it     */
    volatile u32 fail_code;         /* SP_SVM_FAIL_*: why RUNNING was never
                                     * reached (published after teardown)   */
    volatile u32 fail_detail;       /* stage for ENABLE, check bit for VERIFY*/
    SVM_EVENT ev_done;              /* set on launch success or failure      */
    SVM_CTX ctx;
} SVM_CPU;

/* Win32 CONTEXT prefix captured by RtlCaptureContext.  Offsets are the
 * documented AMD64 layout; only the fields the live launch needs are named. */
typedef struct __declspec(align(16)) {
    u64 P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;   /* 0x00 */
    u32 ContextFlags;                                     /* 0x30 */
    u32 MxCsr;                                            /* 0x34 */
    u16 SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;         /* 0x38 */
    u32 EFlags;                                           /* 0x44 */
    u64 Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;                     /* 0x48 */
    u64 Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;           /* 0x78 */
    u64 R8, R9, R10, R11, R12, R13, R14, R15;             /* 0xB8 */
    u64 Rip;                                              /* 0xF8 */
    u8  trailing[0x4D0 - 0x100];                          /* ..0x4D0 */
} SVM_CONTEXT;

/* The C side needs interrupts off from the EFER.SVME write until the assembly
 * loop has cleared it again; otherwise preemption can move the thread to a CPU
 * where SVM was never enabled.  The assembly loop leaves EFER.SVME cleared and
 * interrupts still masked, so the caller re-enables them with svm_sti(). */
void svm_cli(void);
void svm_sti(void);
void svm_stgi(void);
void svm_xmm_save(void* buf);
void svm_xmm_load(void* buf);
void svm_shape_stub(void);

/* C entry points, called from spoof_drv.c. */
int svm_probe(SP_SVM_RESULT* out);
int svm_selftest(SP_SVM_RESULT* out);
int svm_start(SP_SVM_RESULT* out);
int svm_stop(SP_SVM_RESULT* out);
int svm_status(SP_SVM_RESULT* out);
/* Set the per-#VMEXIT TSC compensation credit (cycles).  Tunable at runtime
 * so the CPUID/RDTSC latency can be calibrated without rebuilding the image. */
int svm_tune(u32 credit, SP_SVM_RESULT* out);
/* Apply a per-processor credit correction measured from user mode (the CLI
 * times CPUID on each core and reports how far it is from bare metal).  Each
 * selected processor is pinned, the busy-loop clock is sampled there and the
 * credit is re-anchored to it, so the background thread can keep scaling it
 * with the P-state without ever re-deriving it from a kernel-side sample. */
int svm_credit(const SP_SVM_CREDIT* in, SP_SVM_RESULT* out);

/* C #VMEXIT handler, called by the assembly loops.  Returns 1 to stop. */
int svm_exit_handler(SVM_CTX* ctx);

/* Assembly primitives (spoof_svm_asm.asm). */
u64  svm_read_msr(u32 msr);
void svm_write_msr(u32 msr, u64 value);
void svm_cpuid(u32 leaf, u32 sub, u32 out[4]);
u64  svm_busy_ticks(u32 iters);
u64  svm_read_cr0(void);
u64  svm_read_cr2(void);
u64  svm_read_cr3(void);
u64  svm_read_cr4(void);
u64  svm_read_dr6(void);
u64  svm_read_dr7(void);
u64  svm_read_pat(void);
void svm_read_gdt(void* out10);
void svm_read_idt(void* out10);
void svm_writeeflags(u64 rflags);
void svm_vmsave(u64 vmcb_pa);
void svm_vmload(u64 vmcb_pa);
int  svm_sandbox_run(SVM_CTX* ctx);
void svm_launch(SVM_CTX* ctx);
void svm_vmmcall(u64 magic);

#endif /* SPOOF_SVM_H */
