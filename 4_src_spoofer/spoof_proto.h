/* Wire protocol revision shared by the user-mode tool and the kernel image.
 *
 * This is the ONLY place the value is defined.  The driver is a standalone
 * translation unit (no user-mode headers), so it includes this file directly
 * as "../spoof_proto.h".  Bumping the value here forces both sides to be
 * rebuilt together: a mapped image that reports anything else is refused with
 * a reboot message instead of being driven with a mismatched layout.
 *
 * History:
 *   0x00010005  reply dump, stat counters, completion routine for async
 *               property replies
 *   0x00010006  property replies are rewritten only in the caller's output
 *               buffer after the dispatch returns; the kernel no longer
 *               touches IO_STACK_LOCATION (that caused bugcheck 0x44)
 *   0x00010007  the reply is rewritten from a completion routine planted only
 *               in the topmost stack location of the IRP; lower partmgr hops
 *               (volume, partition, disk) pass through untouched
 *   0x00010008  OP_UNLOAD: the resident image retires the borrowed vehicle
 *               (needed for signeddrv, whose IoCreateDriver wrapper leaves the
 *               service driver object without a DriverUnload)
 *   0x00010009  OP_DISK_RAM: patch the cached disk identity in kernel memory
 *               (classpnp/storport/miniport inquiry buffers, NVMe identify
 *               data) so it survives the park unload instead of only living
 *               in the IRP hook
 *   0x0001000A  resident disk interceptor: every ring-0 identity IOCTL
 *               (STORAGE_QUERY_PROPERTY, STORAGE_PROTOCOL_COMMAND, SCSI
 *               PASS_THROUGH[_DIRECT], ATA PASS_THROUGH[_DIRECT], SMART)
 *               is rewritten from the completion routine, with binary
 *               NGUID/EUI64/NAA/WWID and ATA byte-swapped vectors carried in
 *               SP_RULE.vec[].  The wire layout of SP_RULE changed.
 *   0x0001000B  EAC v3.2.0 gap vectors: OP_EFI (Boot0000 device-path GUID
 *               detour on NtQuerySystemEnvironmentValueEx), OP_ACPI (ACPI
 *               OEM ID / OEM table ID with checksum fixup), OP_GPUUUID
 *               (16-byte NVIDIA GPU UUID found by content).  New ops and
 *               SP_EFI_HDR / SP_ACPI_* / SP_GPU_HDR on the wire.
 *   0x0001000C  OP_GPUUUID also arms the \\.\NvAdminDevice control hook: the
 *               NVAPI reply is rewritten in the caller's output buffer and
 *               the per-code reply samples are published through OP_STAT.
 *               SP_GPU_HDR.reserved[0]=1 requests the hook; REP.reserved bit 0
 *               reports that it is armed.
 *   0x0001000D  F2 escape hook through dxgkrnl!NtGdiDdDDIEscape (Type 0 RM
 *               packages); SP_GPU_HDR.reserved[0] bit1 selects it.
 *   0x0001000E  OP_HV: AMD SVM bring-up.  Sub-ops probe (0) and selftest (1)
 *               run first; the full per-CPU virtualization is added behind
 *               the same op.  SP_SVM_RESULT is published at SP_OFF_DATA.
 *   0x0001000F  OP_HV: per-CPU live virtualization (B2.1).  start (2) and
 *               stop (3) drive every processor through VMRUN/VMMCALL; status
 *               (4) reports the aggregate counters.  SP_SVM_RESULT grew the
 *               per-CPU fields at the end; the old 136-byte layout is still
 *               the prefix, so a 0x0001000E image is refused by the version
 *               check before it can be driven with the larger reply.
 *   0x00010010  OP_HV: stealth.  The live handler hides the hypervisor from
 *               guest CPUID (FN8000_0001.ECX[SVM], FN8000_000A) and delivers
 *               the single-step #DB for emulated instructions; the guest TSC
 *               gets a per-exit offset compensation.  tune (5) sets the
 *               compensation credit in a1 and publishes it in host_flags.
 *   0x00010011  OP_HV: the per-exit TSC credit is kept by a PASSIVE system
 *               thread that re-measures every processor at 4 Hz, so the
 *               residual does not drift with the core clock state.  The reply
 *               grew cal_sweeps/cal_flags and per-CPU credit/residual arrays.
 *   0x00010012  OP_HV: the credit became clock-scaled.  The TSC cost of a
 *               core cycle is measured on each processor with a fixed add
 *               chain and no VM exits, and the credit is rescaled from an
 *               anchor several times a second; a verification sweep with real
 *               CPUID exits re-anchors it every 3 s.  The reply grew
 *               cpu_clk[64] (busy-loop ticks per processor).
 *   0x00010013  OP_HV: the calibration target is self-measured.  The CPUID
 *               exit handler times its own emulated leaf-0 CPUID in ring 0,
 *               which is exactly what a native CPUID costs at the current
 *               clock, and the verification sweep aims the guest-visible cost
 *               at that.  The launch-time native sample is gone (it ran at an
 *               idle clock and was 2.5x off).  The reply grew cpu_meas[64]
 *               (last visible cost) and cpu_tgt[64] (native reference).
 *   0x00010014  OP_HV: the TSC bracket moved into the assembly loop.  It now
 *               starts at the first instruction after VMEXIT and ends at the
 *               last one before VMRUN, so the register stub, VMSAVE/VMLOAD and
 *               the C call are charged to the guest clock instead of leaking
 *               hundreds of ticks of cache-dependent time.  The reply grew
 *               cpu_tail[64]: the minimum round-trip tail that remains
 *               unhideable, which is the floor every credit must respect.
 *   0x00010015  OP_HV: the credit is anchored on the measured tail instead of
 *               on a kernel-side CPUID cost.  User-mode CPUID exits and the
 *               driver's own samples have different tails (~950 vs ~1216
 *               ticks), which is why the previous build centred the probe at
 *               -113 while its own measurement read +145.  The reply grew
 *               cpu_tail0[64] (kernel-mode tail minimum).
 *   0x00010016  OP_HV: credit (6) sets the per-processor TSC credit from a
 *               user-mode calibration.  Neither tail can be the anchor: the
 *               visible cost of an intercepted CPUID is the hardware round
 *               trip minus the credit, and the round trip differs per core by
 *               a couple hundred ticks (cache/P-state), so a formula anchored
 *               on one measured number cannot centre all sixteen.  The CLI
 *               instead times CPUID on each core from ring 3 - the context a
 *               timing check actually runs in - and sends the signed
 *               correction that lands it on the bare-metal cost.  A calibrated
 *               processor is locked: the thread keeps rescaling it with the
 *               clock but never re-anchors it from a kernel-side sample.
 *   0x00010017  OP_HV: the rescale is gone.  A locked processor is never
 *               touched by the controller - no pin, no verify, no clock
 *               multiplication - because the price an intercepted CPUID shows
 *               does not follow the P-state the way the guest's own loop body
 *               does (scaling moved whole cores 250..300 ticks slow).  The
 *               exit handler keeps no clock state either: it only publishes
 *               the measured exit-path cost (cpu_clk, status only).  Same wire
 *               layout as 0x00010016; the bump exists so a resident image from
 *               the previous build is refused with a reboot message instead of
 *               being driven silently.
 *   0x00010018  OP_HV: the credit is carried across P-states by scaling the
 *               ROUND TRIP, not the credit: rt_ref = credit_ref + price_ref is
 *               the measured round trip at the state ring 3 fitted it, and a
 *               fixed cycle count costs clk/clk_ref times as many ticks at the
 *               current clock, so credit = rt_ref*clk/clk_ref - price_ref.
 *               SP_SVM_CREDIT grew price[64] (the price each credit is fitted
 *               for) and SP_SVM_RESULT grew cpu_price[64].  Ratio-of-credit
 *               scaling left the base-clock cores 26 ticks high because it
 *               scales 850 (the credit) instead of ~950 (the round trip).
 *   0x00010019  OP_HV: the P-state signal is APERF/MPERF instead of a timed
 *               busy loop.  dMPERF/dAPERF = P0/f_core exactly, so the exit
 *               round trip (a fixed cycle count) is proportional to it and the
 *               ratio scaling is exact rather than fitted through a probe that
 *               quantised to 136/170/204 on one core.  Same wire layout as
 *               0x00010018; the bump refuses a resident old image.
 *   0x0001001A  OP_HV: the round trip is fitted at two P-states, not one.  The
 *               exit cost is a fixed cycle count (scales with u = P0/f) plus a
 *               frequency-independent part (VMCB memory traffic in ns), i.e.
 *               A(u) = C*u + K, so a single ratio misses K and lands the far
 *               state ~110 ticks off.  SP_SVM_CREDIT grew knot[64]: 1 records
 *               the boost (u, A) pair, 2 the base one, and the handler
 *               interpolates the affine line between them.  Wire layout grew
 *               256 bytes; the bump refuses a resident old image.
 *   0x0001001B  OP_HV: knots are recorded only from a stable measurement
 *               window and only on the correct side of the other knot; the
 *               result block publishes them (cpu_knots/u_hi/u_lo/a_hi/a_lo) so
 *               the CLI can retry the base state until every processor has
 *               both.  0x1001A recorded a base knot every round, so a round
 *               that measured a core still at boost overwrote the base knot
 *               with a boost one (degenerate line, ratio fallback).
 *   0x0001001C  OP_HV: the CLI fits the middle of the band always, not only
 *               when the reading is outside it.  0x1001B accepted an in-band
 *               68/75/134 and stored it as price_ref, so those cores locked the
 *               edge and a tick of noise crossed it.  A base knot has to sit
 *               9000 u below the boost one and the CLI settles 5 s before the
 *               base sweep.
 *   0x0001001E  OP_HV: the affine line is used only when both knots agree with
 *               the proportional law to within 2%; otherwise the handler falls
 *               back to the boost-knot ratio.  0x1001D showed the base sample
 *               can pair a 3.4 GHz round trip with a 3.7 GHz u (the core ramps
 *               during the burst), which tilted the line ~5% and read the idle
 *               price 35 ticks high.  R is very nearly C*u here (K~40 ticks),
 *               and the ratio uses the instantaneous u, so it rides the ramp.
 *               The CLI now also warms a base core before trusting a sample and
 *               grades each processor on 2 of 3 readings.  Same wire layout.
 *   0x0001001F  OP_HV: the ratio fallback is anchored at the knot itself, not
 *               at credit_ref/clk_ref.  0x1001E's fallback paired a credit_ref
 *               that the fit had already moved to the base state with a clk_ref
 *               that still named the boost knot, so it multiplied the base
 *               round trip by the boost->base ratio twice and read the four
 *               cores that missed the 2% guard ~250 ticks low.  The handler now
 *               scales the A of the knot nearest the current u, so the round
 *               trip and the clock it is scaled by always belong together.
 *               Same wire layout.
 *   0x00010020  OP_HV: fix a divide error in the 0x1001F fallback.  The branch
 *               was gated on `knots & 3u`, which is also true with one knot,
 *               so a core whose base knot had not been recorded yet selected
 *               u_lo = 0 as the ratio denominator and executed `div 0` on the
 *               host stack: bugcheck 0x1AA EXCEPTION_ON_INVALID_STACK (RAM
 *               shows 0xC0000094 at spoof_drv+0x17787).  The branch now
 *               requires both knots, the single-knot ratios are reachable
 *               again, and a zero denominator keeps the live credit instead.
 *               Same wire layout; the bump refuses a resident 0x1001F image.
 */
#ifndef SPOOF_PROTO_H
#define SPOOF_PROTO_H

#define SPOOF_WIRE_PROTO 0x00010020u

/* OP_HV sub-commands. */
#define SP_HV_PROBE     0u
#define SP_HV_SELFTEST  1u
#define SP_HV_START     2u
#define SP_HV_STOP      3u
#define SP_HV_STATUS    4u
#define SP_HV_TUNE      5u
#define SP_HV_CREDIT    6u

/* OP_HV stages.  These live in the shared header because the driver does not
 * include spoof.h (it would pull in the Win32 types). */
#define SP_SVM_ST_OK          0xD0u
#define SP_SVM_ST_NOSVM       0xD1u
#define SP_SVM_ST_SVMDIS      0xD2u
#define SP_SVM_ST_HYPERVISOR  0xD3u
#define SP_SVM_ST_ALLOC       0xD4u
#define SP_SVM_ST_VMRUN       0xD5u
#define SP_SVM_ST_BADEXIT     0xD6u
#define SP_SVM_ST_NOTIMPL     0xD7u
#define SP_SVM_ST_BUSY        0xD8u   /* EFER.SVME already set by someone   */
#define SP_SVM_ST_ENABLE      0xD9u   /* VM_CR / EFER / HSAVE write failed  */
#define SP_SVM_ST_VERIFY      0xDAu   /* VMCB or physical layout read-back  */
#define SP_SVM_ST_IRQL        0xDBu   /* selftest needs PASSIVE_LEVEL       */
#define SP_SVM_ST_LAUNCH      0xDCu   /* thread/event/block allocation      */
#define SP_SVM_ST_TIMEOUT     0xDDu   /* a processor did not signal ready   */
#define SP_SVM_ST_PARTIAL     0xDEu   /* some processors virtualized        */
#define SP_SVM_ST_STOPFAIL    0xDFu   /* a processor refused to devirtualize*/
#define SP_SVM_ST_ACTIVE      0xE0u   /* already virtualized                */
#define SP_SVM_ST_GROUP       0xE1u   /* more than one processor group      */
#define SP_SVM_ST_NOLIVE      0xE2u   /* status/stop with nothing running   */

/* SP_SVM_RESULT.flags bits. */
#define SP_SVM_F_SVM          (1u << 0)
#define SP_SVM_F_SVME         (1u << 1)  /* EFER.SVME was already set       */
#define SP_SVM_F_NPT          (1u << 2)
#define SP_SVM_F_HYPERVISOR   (1u << 3)
#define SP_SVM_F_SVMDIS       (1u << 4)
#define SP_SVM_F_LOCK         (1u << 5)
#define SP_SVM_F_RAN          (1u << 6)  /* guest reached HLT               */
#define SP_SVM_F_VMCR         (1u << 7)  /* VM_CR was changed and restored  */
#define SP_SVM_F_LIVE         (1u << 8)  /* processors are virtualized      */
#define SP_SVM_F_STOPPED      (1u << 9)  /* start then stop completed       */
#define SP_SVM_F_VMMCALL      (1u << 10) /* the magic VMMCALL path was used */

/* Slots the diagnostics arrays cover (mirrors the driver's SVM_CPU_MAX). */
#define SP_SVM_CPU_SLOTS  64u

/* Result block the driver publishes at SP_OFF_DATA for OP_HV.  Fixed-width
 * fields only: the same bytes are read by the 64-bit user-mode tool. */
typedef struct {
    unsigned int       stage;         /* SP_SVM_ST_*                        */
    unsigned int       flags;         /* bit0 SVM, bit1 SVME already on,    */
                                      /* bit2 NPT, bit3 hypervisor present  */
    unsigned long long exits;         /* #VMEXITs handled                   */
    unsigned long long last_exit;     /* last exit code                     */
    unsigned long long cpuid_exits;
    unsigned long long hlt_exits;
    unsigned long long msr_exits;
    unsigned long long exc_exits;
    unsigned long long invalid;
    unsigned long long host_cr3;
    unsigned long long host_efer;
    unsigned long long vm_cr;
    unsigned long long svm_features;  /* CPUID 8000_000A EDX:EAX            */
    unsigned long long cpuid_leaf;    /* RAX observed at the CPUID exit     */
    unsigned long long cpuid_rax;
    unsigned long long cpuid_rbx;
    unsigned long long cpuid_rcx;
    unsigned long long cpuid_rdx;
    /* B2.1 aggregate (appended; the 136-byte prefix above is unchanged). */
    unsigned long long cpus_total;    /* active processors seen at start    */
    unsigned long long cpus_running;  /* processors currently virtualized   */
    unsigned long long cpus_failed;   /* processors that failed to launch   */
    unsigned long long cpu_mask;      /* bit i set: processor i virtualized */
    unsigned long long vmmcall_exits; /* magic VMMCALL stops handled        */
    unsigned long long host_flags;    /* whatever the caller wants to keep  */
    /* B2.2 per-processor launch diagnostics (appended).  A failed start used
     * to free the per-CPU block before publishing, so the only thing the
     * caller saw was "cpus=0" with every counter zeroed.  These fields are
     * filled before any teardown, and cpu_fail packs (detail << 16) | code
     * with SP_SVM_FAIL_* in the low half. */
    unsigned long long fail_mask;     /* bit i set: slot i failed to launch */
    unsigned int       cpu_index[SP_SVM_CPU_SLOTS];
    unsigned int       cpu_state[SP_SVM_CPU_SLOTS];   /* final SVM_CS_*      */
    unsigned int       cpu_fail[SP_SVM_CPU_SLOTS];    /* code | detail << 16 */
    unsigned long long cpu_last_exit[SP_SVM_CPU_SLOTS];
    /* B2.3 background TSC calibration (appended).  cal_flags bit0 = auto
     * tuning enabled, bit1 = the controller thread exists, bit2 = at least
     * one processor carries a user-mode calibrated (locked) credit. */
    unsigned long long cal_sweeps;
    unsigned long long cal_flags;    unsigned long long cpu_credit[SP_SVM_CPU_SLOTS];
    unsigned long long cpu_resid[SP_SVM_CPU_SLOTS];
    /* Busy-loop ticks measured on each processor (fixed add chain, no VM
     * exits): how many TSC ticks one core cycle costs right now, i.e. the
     * factor the credit is scaled by. */
    unsigned long long cpu_clk[SP_SVM_CPU_SLOTS];
    /* Last guest-visible CPUID cost and the native cost measured in ring 0 by
     * the exit handler on the same processor: the calibration target. */
    unsigned long long cpu_meas[SP_SVM_CPU_SLOTS];
    unsigned long long cpu_tgt[SP_SVM_CPU_SLOTS];
    /* Minimum unmeasured tail of the round trip on each processor: the part a
     * fixed per-exit credit can never hide.  `cpu_tail` is user-mode CPUID
     * exits (what a timing check sees), `cpu_tail0` is the driver's own
     * kernel-mode samples. */
    unsigned long long cpu_tail[SP_SVM_CPU_SLOTS];
    unsigned long long cpu_tail0[SP_SVM_CPU_SLOTS];
    /* The guest-visible price each locked credit was fitted for.  The handler
     * keeps that price constant across P-states by scaling the round trip
     * (credit + price) with the per-exit clock sample, so this is the anchor a
     * status check compares the live price against. */
    unsigned long long cpu_price[SP_SVM_CPU_SLOTS];
    /* Affine round-trip fit, per processor: bit0 of cpu_knots = the boost
     * (u_hi, a_hi) pair is valid, bit1 = the base (u_lo, a_lo) pair.  The
     * handler draws A(u) through them and uses credit = A - price.  With only
     * one knot it falls back to ratio scaling. */
    unsigned int       cpu_knots[SP_SVM_CPU_SLOTS];
    unsigned long long cpu_u_hi[SP_SVM_CPU_SLOTS];
    unsigned long long cpu_u_lo[SP_SVM_CPU_SLOTS];
    unsigned long long cpu_a_hi[SP_SVM_CPU_SLOTS];
    unsigned long long cpu_a_lo[SP_SVM_CPU_SLOTS];
} SP_SVM_RESULT;

/* SP_HV_CREDIT input block (the request data area).  `mask` selects the
 * processors the entry applies to; `delta[cpu]` is the signed correction in
 * TSC ticks to add to that processor's per-exit credit, and `price[cpu]` is
 * the guest-visible price that credit is fitted for (`med - delta`, measured
 * by the same ring-3 loop).  `lock` freezes the anchor; the handler then
 * scales the round trip, never the credit, when the clock moves.  The reply is
 * a fresh SP_SVM_RESULT. */
typedef struct {
    unsigned long long mask;
    int                lock;
    int                delta[SP_SVM_CPU_SLOTS];
    int                price[SP_SVM_CPU_SLOTS];
    /* Which affine knot this application records for the processor: 1 = the
     * boost state, 2 = the base state, 0 = plain correction.  A knot stores the
     * (u, round trip) pair the price was measured at, and two of them make the
     * exit-path cost an exact affine function of u. */
    int                knot[SP_SVM_CPU_SLOTS];
} SP_SVM_CREDIT;

/* SP_SVM_RESULT.cpu_fail low half: why a processor did not reach RUNNING. */#define SP_SVM_FAIL_PIN      1u   /* processor could not be pinned         */
#define SP_SVM_FAIL_THREAD   2u   /* PsCreateSystemThread failed           */
#define SP_SVM_FAIL_ENABLE   3u   /* svm_enable failed; detail = stage     */
#define SP_SVM_FAIL_VERIFY   4u   /* svm_verify_live failed; detail = bit  */
#define SP_SVM_FAIL_INVALID  5u   /* first VMRUN exited with VMEXIT_INVALID*/
#define SP_SVM_FAIL_CLEANUP  6u   /* enable could not be undone            */

#endif /* SPOOF_PROTO_H */
