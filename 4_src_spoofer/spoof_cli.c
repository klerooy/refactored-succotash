/* spoof_cli.c - scriptable command line. */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <intrin.h>

static void usage(void) {
    printf(
"RRSpoof " SPOOF_VERSION " - hardware identity spoofer\n"
"\n"
"usage: RRSpoof.exe <action> [options]\n"
"\n"
"actions:\n"
"  scan        read and show the current identity\n"
"  apply       replace the selected vectors\n"
"  verify      compare the live machine against the journal (exit 1 if any\n"
"              selected vector is missing or drifted)\n"
"  preflight   verify plus driver/admin state; use before launching the game\n"
"  audit       read-only list of every game-visible identifier and where it\n"
"              lives (Unity/Sentry/Kefir/EOS); run before and after apply\n"
"  residual    read-only report of identifiers that remain hardware-derived\n"
"  drivers     read-only scan for running known-conflict kernel drivers and\n"
"              services staged from a user-writable path\n"
"  consistency read-only report of registry-vs-hardware mismatches (exit 1 if\n"
"              any; these are what an anti-cheat flags as tampering)\n"
"  heal        rebuild the SMBIOS cache, BIOS mirror, SystemInformation, CPU\n"
"              name and disk PnP model from raw hardware (no journal needed)\n"
"  cycle       restore --force then apply then preflight (post-reboot pass)\n"
"  rotate      delete the seed and prior-id files; next apply is a new machine\n"
"              (refuses while any journal is active)\n"
"  park        unload the park-mode image and delete its service key/file\n"
"  disarm      stop the resident worker and remove every kernel hook; the\n"
"              hidden image itself stays resident until reboot\n"
"  repair      rebuild the display name from the adapter's real string; for a\n"
"              journal whose \"original\" is itself a spoof\n"
"  restore     put every journaled value back\n"
"  disable     alias for restore\n"
"  status      admin, driver and journal state\n"
"  driver      load the kernel image through the byovd stage and hide it\n"
"  stat        kernel-hook counters (disk/TPM/NV) when the image is loaded\n"
"  dump        last disk query reply captured by the kernel hook\n"
"  nvdump      NV control-hook IOCTL codes and captured replies (GPU UUID)\n"
"  gpuuid      isolated NVIDIA control-hook test: arm the UUID pair, query\n"
"              NVML, then restore the pair (requires a resident image)\n"
"  hv          AMD SVM capability probe, sandbox self-test or live per-CPU\n"
"              virtualization (requires a resident image; use --hv-probe /\n"
"              --hv-test / --hv-start / --hv-status / --hv-stop /\n"
"              --hv-tune <cycles>)\n"
"  diskprobe   read-only: print every ring-0 identity reply per physical drive\n"
"              (descriptor, StorageDeviceId, NVMe Identify, ATA IDENTIFY, VPD)\n"
"  diskplan    read-only: print the replacement identity and the exact byte\n"
"              vectors apply will send to the kernel\n"
"  diskcheck   pass/fail: compare every ring-0 disk path against the disk\n"
"              journal (run elevated after apply, with the image resident)\n"
"  rearm       re-arm a resident image from the existing disk journal (no\n"
"              registry or hardware read); use after `driver --no-park`\n"
"  install-autostart   run 'cycle' elevated at every logon\n"
"  remove-autostart    delete that logon task\n"
"  selftest    offline parser and journal tests\n"
"\n"
"vectors (on by default; machine SID and gpu are opt-in):\n"
"  --no-disk           skip the disk PnP model strings\n"
"  --no-firmware       skip the SMBIOS strings in the mssmbios registry cache\n"
"  --no-bios-registry  skip HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS\n"
"  --no-nic            skip the network adapter MAC\n"
"  --gpu               enable the GPU identity strings (off: the name cannot\n"
"                      agree with the real PCI device id EAC reads)\n"
"  --no-gpu            skip the GPU identity (default)\n"
"  --no-monitor        skip monitor EDID\n"
"  --no-winid          skip MachineGuid/ProductId/SQM/install date\n"
"  --no-volume         skip the NTFS volume serial (default: system volume;\n"
"                      visible to the mounted volume after the next boot)\n"
"  --no-tpm            skip the TPM firmware version and endorsement key\n"
"  --tpm-quote-key     also invalidate EAC's TPM platform quote key\n"
"  --tpm-clear         apply: evict EAC's persistent TPM objects through TBS\n"
"                      (one time per ban cycle; Windows SRK/Hello keys kept).\n"
"                      With no live TPM use the firmware TPM Clear instead\n"
"  --no-extra          skip HwProfileGuid/BuildGUID/SusClientId/InstallationID\n"
"  --no-traces         skip the game analytics/crash/device-id cleanup\n"
"  --no-gameids        skip the cached Sentry/Unity/EOS/Kefir id reset\n"
"  --no-hostname       skip the Windows computer name rotation\n"
"  --pnp               also rewrite the storage bus-reported description\n"
"                      (opt-in; implies --disk; needs elevation)\n"
"  --gpt               also replace the GPT DiskGUID on non-system disks\n"
"                      (opt-in; raw write, reversible from the journal)\n"
"  --no-efi            skip EAC's OfflineUniqueIDRandomSeed UEFI variable\n"
"  --no-boot           skip the Boot0000 HD() partition GUID detour (G5)\n"
"  --boot              only the Boot0000 detour (isolation test; implies\n"
"                      --no-park and no other vector)\n"
"  --no-acpi           skip the ACPI OEM ID / OEM table ID rewrite (G7)\n"
"  --no-gpu-uuid       skip the NVIDIA 16-byte GPU UUID patch (G6)\n"
"  --gpu-irp           GPU UUID: NVAPI control-dispatch replies only\n"
"  --gpu-esc           GPU UUID: D3DKMTEscape responses only (nvidia-smi)\n"
"  --gpu-both          GPU UUID: both reply vectors (default)\n"
"  --hv-probe          hv: CPUID/VM_CR/EFER capability probe only (no VMRUN)\n"
"  --hv-test           hv: run the 32-bit sandbox guest (VMRUN, CPUID, HLT)\n"
"  --hv-tune <cycles>  hv: extra cycles hidden per #VMEXIT (TSC compensation)\n"
"  --hv-bare           hv: record the bare-metal CPUID cost per processor\n"
"                      (run with the hypervisor stopped; writes hv_bare.dat)\n"
"  --hv-cal            hv: centre every processor's visible CPUID cost on the\n"
"                      bare-metal figure (user-mode timing, locked credit)\n""  --winid             only the Windows identity vector\n"
"  --stealth           skip the ProcessorNameString mirror so the registry\n"
"                      CPU name agrees with CPUID (on by default)\n"
"  --machine-sid       request machine SID rotation (not applied by this build)\n"
"  --volume D:         select one volume for the volume vector\n"
"\n"
"options:\n"
"  --dry-run           show what would change, write nothing\n"
"  --force             restore even when the live value drifted\n"
"  --verbose           per-value debug output\n"
"  --quiet             only warnings, errors and the final verdict\n"
"  --kernel            load driver\\spoof_drv.sys via the byovd stage and drive\n"
"                      the disk/TPM/SMBIOS hooks (default; needs elevation; the\n"
"                      image is hidden and stays resident until reboot)\n"
"  --no-driver         registry-only fallback: the disk IOCTL, physical SMBIOS\n"
"                      table and TPM stay real (mismatch vectors)\n"
"  --driver            alias for --kernel\n"
"  --park              load the image, apply the vectors, then unload it so no\n"
"                      staged module is visible to EAC at launch (the cached\n"
"                      disk descriptor keeps the new identity via the pool\n"
"                      patch; TPM replies become real; registry stays spoofed).\n"
"                      Persisted: cycle/preflight use the same mode\n"
"  --no-park           leave the image resident (default); clears the marker\n"
"  --no-ram            apply: skip the cached-identity pool sweep (the hook alone\n"
"                      keeps the descriptor fake; park mode then reverts to the\n"
"                      real serial after unload). Use it to isolate the sweep\n"
"                      when debugging a storage-stack crash\n"
"  --no-hook           apply: leave the disk IOCTL hook disarmed (the registry\n"
"                      and PnP cache are still patched). Use it to exercise\n"
"                      `ram` on its own when debugging a storage-stack crash\n"
"  --usb               disk: also rewrite removable USB media (default: USB\n"
"                      drives are skipped and keep their real serial)\n"
"  --allow-resident    preflight: do not fail on a still-mapped staged module\n"
"  --new-id            apply: rotate the persistent seed first (fresh identity;\n"
"                      same as running `rotate` before apply)\n"
"  --keep-progress     traces: keep player_prefs/settings progress files\n"
"  --deep-traces       traces: also purge the local Steam userdata copy\n"
"  --gui               open the GUI\n"
"  -h, --help          this text\n");
}

static int wants_help(int argc, char** argv) {
    int i;
    for (i = 1; i < argc; ++i)
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) return 1;
    return 0;
}

/* ---- live stealth: timing report from ring 3 ---------------------------- */
/* What a guest-side check sees for one intercepted CPUID is RDTSC, CPUID,
 * RDTSC, timed the way an anti-cheat times it.  The assembly loop keeps the
 * per-exit credit so that this pair lands on the native cost, and this
 * function is the instrument that says whether it did: it times the same pair
 * on every processor and compares the mean with the bare-metal capture taken
 * before the hypervisor started.
 *
 * The band is the native envelope itself.  The capture stores the fastest
 * observed CPUID (68 ticks at boost); this part's base clock doubles that
 * (102..136), so 68..136 is what the same instruction costs natively.  A core
 * below the floor is the actual tell - a CPUID the hardware cannot execute
 * that fast - while a core at the top is just a core sitting at the base
 * clock.  The mean, not the minimum, is the reported figure: a single sample
 * can always be stretched by an interrupt, never shortened on bare metal.
 */
#define HV_CAL_SLACK 68           /* native ceiling = 2x the boost floor */
/* Native CPUID latency in units of the bare RDTSC pair, i.e. of the rdtsc the
 * checker times against its CPUID: 3.41x on this microarchitecture.  The ring-3
 * fit samples the pair at the same moment as its CPUID samples, so 34 ticks of
 * a plain rdtsc on an idle desktop means ~116 ticks of native CPUID latency,
 * which is what the guest has to show there.  A fixed 102-tick target (the
 * middle of the 68..136 envelope) is a half-quantum faster than that, and the
 * live probes read 65-71 against a bare 86-89 until this was fitted per state.
 * Above ~3.5x the fit lands on the envelope ceiling and the cal verdict starts
 * dropping processors; below ~3.3x the visible price sits under the native one
 * again. */
#define HV_NATIVE_PCT 341
#define HV_NATIVE_BASE_MIN 30     /* below this the pair was taken at boost   */
#define HV_CAL_SAMPLES 800
#define HV_CAL_BURN 9000000ull    /* ~2 ms of core work: max boost */
#define HV_CAL_FILE "hv_bare.dat"
#define HV_CAL_HEADER "rrcpuid-ticks-1"

static unsigned long long hv_time_cpuid(unsigned n) {
    unsigned long long best = ~0ull;
    unsigned i;
    int r[4];
    for (i = 0; i < n; ++i) {
        unsigned long long t0, t1, d;
        _ReadWriteBarrier();
        t0 = __rdtsc();
        _ReadWriteBarrier();
        __cpuid(r, 0);
        _ReadWriteBarrier();
        t1 = __rdtsc();
        _ReadWriteBarrier();
        d = t1 - t0;
        if (d < best) best = d;
    }
    return best;
}

/* TSC ticks for a fixed dependent multiply chain, used only to heat one core:
 * a core that has just done a couple of milliseconds of real work sits at its
 * maximum boost, so a bare figure and a live figure taken the same way are
 * comparable even though this machine moves between 3.4 and 4.65 GHz (102 and
 * 68 ticks for the same CPUID pair).  No volatile: the chain has to stay in
 * registers to be a clock probe rather than a store-forwarding probe. */
static unsigned long long hv_sink;
static void hv_burn(unsigned long long ticks) {
    unsigned long long t0 = __rdtsc(), x = 0x9E3779B97F4A7C15ull;
    for (;;) {
        unsigned i;
        for (i = 0; i < 256; ++i)
            x = x * 6364136223846793005ull + 1442695040888963407ull;
        if (__rdtsc() - t0 >= ticks) break;
    }
    hv_sink ^= x;
}

/* The clock the CPUID pair was measured at is not usable as a reference: a
 * 2 ms burn puts cpu1 in boost and leaves cpu0 next to it at the base clock,
 * so one run reads 68 on one core and 102 on the other, and the multiplier
 * chain does not separate the two states (cpu8 reads 102 with the same chain
 * as cpu1's 68).  So the target is not "this core's own bare figure" but "the
 * slowest native reading this machine produces, plus a small margin": never
 * faster than native (that is the tell), never outside the native envelope. */

/* Pin to one processor, let the previous migration settle, then measure.
 * The throw-away batch runs the CPUID path once so page faults and branch
 * predictor state are not part of the sample. */
static unsigned long long hv_cpu_min(unsigned cpu) {
    DWORD_PTR old;
    unsigned long long v;
    if (cpu >= 64) return 0;
    old = SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1ull << cpu);
    if (!old) return 0;
    (void)hv_time_cpuid(100);
    v = hv_time_cpuid(HV_CAL_SAMPLES);
    SetThreadAffinityMask(GetCurrentThread(), old);
    return v;
}

/* Sample the CPUID pair on one processor, after driving it to its maximum
 * boost.  The figure is not compared per core (see above), so it only has to
 * be taken the same way on both sides of the start. */
static int hv_sample(unsigned cpu, unsigned long long* cpuid) {
    DWORD_PTR old;
    *cpuid = 0;
    if (cpu >= 64) return 0;
    old = SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1ull << cpu);
    if (!old) return 0;
    hv_burn(HV_CAL_BURN);
    (void)hv_time_cpuid(100);
    *cpuid = hv_time_cpuid(HV_CAL_SAMPLES);
    SetThreadAffinityMask(GetCurrentThread(), old);
    return *cpuid != 0;
}

static int hv_bare_run(void) {
    unsigned cpus = GetActiveProcessorCount(0), i;
    FILE* f;
    if (cpus > 64) cpus = 64;
    f = fopen(HV_CAL_FILE, "w");
    if (!f) {
        sp_log(SP_LOG_ERR, "cal: cannot write %s", HV_CAL_FILE);
        return 1;
    }
    fprintf(f, "%s\n", HV_CAL_HEADER);
    sp_log(SP_LOG_INFO,
           "cal: bare-metal CPUID cost per processor (%s)", HV_CAL_FILE);
    for (i = 0; i < cpus; ++i) {
        unsigned long long v;
        if (!hv_sample(i, &v)) v = 0;
        fprintf(f, "%llu\n", v);
        sp_log(SP_LOG_INFO, "cal cpu=%u bare=%llu", i, v);
    }
    fclose(f);
    return 0;
}

static int hv_bare_load(unsigned long long* bare, unsigned n) {
    FILE* f = fopen(HV_CAL_FILE, "r");
    char hdr[64];
    unsigned i;
    if (!f) return 0;
    /* A file written before the ratio capture holds raw ticks, which are not
     * comparable with a live figure taken at an unknown clock. */
    if (!fgets(hdr, (int)sizeof hdr, f) ||
        strncmp(hdr, HV_CAL_HEADER, sizeof HV_CAL_HEADER - 1) != 0) {
        fclose(f);
        return 0;
    }
    for (i = 0; i < n; ++i)
        if (fscanf(f, "%llu", &bare[i]) != 1) { fclose(f); return 0; }
    fclose(f);
    return 1;
}

/* Empty mask = "calibration finished".  The driver keeps its rescale thread
 * stopped for the whole run (otherwise a verify pass re-anchors the cores that
 * are not locked yet and silently undoes the rounds that came before), so the
 * credits only keep following the P-state once this hands them back. */
static int hv_cmp_ll(const void* a, const void* b) {
    long long x = *(const long long*)a, y = *(const long long*)b;
    return (x > y) - (x < y);
}

/* Cost of the RDTSC/RDTSC pair a checker times next to its CPUID/RDTSC pair,
 * sampled inside the same window as the CPUID pairs so both belong to one
 * P-state.  Both figures are core-cycle counts, so the native CPUID latency is
 * a fixed multiple of this one (3.66x on this microarchitecture) and the
 * multiple does not move with the P-state, while the absolute native price
 * does: 94 ticks at the boost clock, 118 at the desktop clock, 136 at the
 * floor.  That is why the fit target has to be recomputed per state instead of
 * being nailed to the middle of the envelope - see HV_NATIVE_PCT. */
static long long g_pair_base;

/* Diagnostic override for the base-pass fit target (`HV_TGT`, ticks).  The
 * native price the guest has to show depends on the machine's clock states, so
 * this makes the figure sweepable without a rebuild while calibrating it.  It
 * does not change any wire layout or driver behaviour. */
static long long g_target_override;

/* Median of n RDTSC/CPUID/RDTSC pairs on the current processor.  The mean is
 * the wrong statistic for a controller: one interrupt inside the pair adds
 * thousands of ticks to a single sample and drags the average with it, while
 * the histogram a check builds reports percentiles.  Negative samples are
 * kept - a wrapped guest clock (credit larger than the round trip) is exactly
 * the error the loop has to see, and the old unsigned compare turned every
 * overshoot into "no reading" instead.  Samples outside +/-4000 are the ones
 * an interrupt stretched or a preemption split, not the instruction. */
static int hv_pair_med(unsigned n, long long* med, long long* lo, long long* hi) {
    long long buf[HV_CAL_SAMPLES];
    long long bbuf[HV_CAL_SAMPLES];
    unsigned i, kept = 0, bkept = 0;
    int r[4];

    if (n > HV_CAL_SAMPLES) n = HV_CAL_SAMPLES;
    for (i = 0; i < n; ++i) {
        unsigned long long t0, t1;
        long long d;
        _ReadWriteBarrier();
        t0 = __rdtsc();
        _ReadWriteBarrier();
        __cpuid(r, 0);
        _ReadWriteBarrier();
        t1 = __rdtsc();
        _ReadWriteBarrier();
        d = (long long)(t1 - t0);
        if (d > -4000 && d < 4000) buf[kept++] = d;
        /* The bare pair, immediately after: same core, same state. */
        _ReadWriteBarrier();
        t0 = __rdtsc();
        _ReadWriteBarrier();
        t1 = __rdtsc();
        _ReadWriteBarrier();
        d = (long long)(t1 - t0);
        if (d > 2 && d < 400) bbuf[bkept++] = d;
    }
    if (!kept) return 0;
    qsort(buf, kept, sizeof buf[0], hv_cmp_ll);
    *med = buf[kept / 2];
    if (lo) *lo = buf[0];
    if (hi) *hi = buf[kept - 1];
    if (bkept) {
        qsort(bbuf, bkept, sizeof bbuf[0], hv_cmp_ll);
        g_pair_base = bbuf[bkept / 2];
    }
    return 1;
}

/* The controller.  Everything the kernel can measure is measured in ring 0,
 * and that is not the price a check sees: the same RDTSC/CPUID/RDTSC pair on
 * the same processor reads about eighty ticks apart between the two rings, and
 * the gap moves with the exit path, so no fixed bias makes the kernel-side
 * servo land on the user-visible figure.  What does land on it is the pair
 * itself, timed in ring 3 exactly the way a check times it, so that is what
 * owns the credit here: measure every processor, send the miss to the driver
 * as a per-processor correction (SP_HV_CREDIT), repeat until each core is
 * inside the native band, then lock the lot.  A locked core is not measured or
 * rescaled by the background thread any more: the value the ring-3 loop fitted
 * is the value the guest reads, and the per-exit status field `clk=` reports
 * the cost of the exit path so a later drift can be attributed to the P-state
 * instead of guessed at.
 *
 * The band is anchored on the slowest native reading captured before the start,
 * not on each core's own figure: in one bare capture half the cores read 68 and
 * half 102, and which is which is not stable between runs, while the guest must
 * simply never time faster than native (that is the tell) and never leave the
 * native envelope. */
#define HV_CAL_ROUNDS 6
#define HV_CAL_STEP   512          /* most one round may move a core       */
#define HV_CAL_BASE_TRIES 12       /* per-processor base-knot attempts     */
/* Apply one processor's correction and, crucially, do it while the core is
 * still in the state the price was measured in.  The driver anchors the fitted
 * credit to a clock sample it takes at this request; a batched request sent
 * after all sixteen cores were measured anchors the first core at a clock it
 * left ~150 ms earlier, and the exit handler then scales from the wrong
 * P-state - which is worth the full 238-tick step on its own. */
static int hv_apply(unsigned cpu, long long delta, long long price, int knot,
                    SP_SVM_RESULT* res) {
    SP_SVM_CREDIT cr;
    SP_REP rep;

    if (cpu >= 64) return 0;
    memset(&cr, 0, sizeof cr);
    cr.mask = 1ull << cpu;
    cr.lock = 1;
    cr.delta[cpu] = (int)delta;
    cr.price[cpu] = (int)price;
    /* 1 = the boost knot, 2 = the base knot (record once), 3 = the base knot
     * (replace it even at the same u).  Two knots make the exit-path cost an
     * exact affine function of the P-state instead of a ratio extrapolated
     * from one. */
    cr.knot[cpu] = knot;
    return sp_chan_hv_credit(&cr, res, &rep, 15000);
}

/* Median of one processor's pair samples, optionally after driving it to its
 * maximum boost.  The burn is what selects the P-state on purpose: the boost
 * pass must measure the state a loaded game produces, the base pass the state
 * an idle desktop produces, and the two are 238 ticks apart.
 *
 * Pinned measurement without the automatic release: a fitting call has to send
 * the correction before the thread leaves the core, because the driver anchors
 * the fitted credit to a clock sample taken inside the request.  If the request
 * is handled after the thread migrated, that sample belongs to whatever P-state
 * the core drifted into, while the price was measured in the burned one - the
 * two differ by the full boost/base step and every later exit is scaled wrong. */
static int hv_measure_pinned(unsigned cpu, int burn, long long* med,
                             long long* lo, long long* hi, DWORD_PTR* saved) {
    DWORD_PTR old;
    int ok;

    if (cpu >= 64) return 0;
    old = SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1ull << cpu);
    if (!old) return 0;
    if (burn) hv_burn(HV_CAL_BURN);
    (void)hv_time_cpuid(100);
    ok = hv_pair_med(HV_CAL_SAMPLES, med, lo, hi);
    *saved = old;
    if (!ok) SetThreadAffinityMask(GetCurrentThread(), old);
    return ok;
}

/* Read-only measurement for the verification passes. */
static int hv_measure(unsigned cpu, int burn, long long* med, long long* lo,
                      long long* hi) {
    DWORD_PTR old;
    int ok;

    ok = hv_measure_pinned(cpu, burn, med, lo, hi, &old);
    if (ok) SetThreadAffinityMask(GetCurrentThread(), old);
    return ok;
}

/* Base-state measurement: idle the pinned core so it drops to the base
 * P-state, then measure immediately with a short burst.  The long burned
 * window used for the boost knot is exactly wrong here - 800 pairs keep the
 * core loaded for ~2 ms, long enough for it to ramp back to boost, and then
 * the median belongs to a state the window average does not.  128 pairs is
 * ~0.2 ms: short enough to finish before the ramp. */
#define HV_CAL_BASE_SAMPLES 128
#define HV_CAL_BASE_PRIME   200    /* CPUID exits that let clk_slow catch up  */
#define HV_CAL_BASE_IDLE    400    /* ms the core idles before a base sample */
static int hv_measure_base(unsigned cpu, long long* med, long long* lo,
                           long long* hi, DWORD_PTR* saved) {
    DWORD_PTR old;
    int ok;

    if (cpu >= 64) return 0;
    old = SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1ull << cpu);
    if (!old) return 0;
    Sleep(HV_CAL_BASE_IDLE);
    /* Prime the driver's frequency EMA before the samples that are kept.  The
     * handler's clock is a 1/8 exponential average of the exits it sees; after
     * an idle gap it still holds the boost value, so the first ~50 exits of the
     * window run with a credit carried from the other P-state.  The hot path
     * already primes (hv_measure_pinned does), the base path did not - which is
     * why its medians swung by 300 ticks and recorded bogus knots (cpu5:
     * A=1358).  200 exits (~0.1 ms) converge the average without moving the
     * core off the base clock. */
    (void)hv_time_cpuid(HV_CAL_BASE_PRIME);
    ok = hv_pair_med(HV_CAL_BASE_SAMPLES, med, lo, hi);
    *saved = old;
    if (!ok) SetThreadAffinityMask(GetCurrentThread(), old);
    return ok;
}

/* The result arrays are in per-CPU block order, not processor order. */
static unsigned hv_slot(const SP_SVM_RESULT* r, unsigned cpu) {
    unsigned i, n = (unsigned)r->cpus_total;

    if (n > SP_SVM_CPU_SLOTS) n = SP_SVM_CPU_SLOTS;
    for (i = 0; i < n; ++i)
        if (r->cpu_index[i] == cpu) return i;
    return SP_SVM_CPU_SLOTS;
}

static int hv_cal_run(void) {
    SP_SVM_RESULT res;
    SP_REP rep;
    unsigned long long bare[64], n, floor_ticks, ceil_ticks, target, live_mask;
    unsigned ids[64];
    unsigned hot_clk[64];
    unsigned i, round, seen = 0, bad = 0, converged = 0;

    memset(&res, 0, sizeof res);
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_hv(SP_HV_STATUS, &res, &rep, 15000)) {
        sp_log(SP_LOG_ERR, "cal: channel did not answer");
        return 1;
    }
    if (!(res.flags & SP_SVM_F_LIVE)) {
        sp_log(SP_LOG_ERR, "cal: the hypervisor is not running");
        return 1;
    }
    n = res.cpus_total;
    if (n > 64) n = 64;
    for (i = 0; i < (unsigned)n; ++i) ids[i] = res.cpu_index[i];
    /* Kept aside: the credit reply is a fresh SP_SVM_RESULT and overwrites
     * `res`, so the processor list this loop walks must not come from there. */
    live_mask = res.cpu_mask;

    if (!hv_bare_load(bare, (unsigned)n)) {
        sp_log(SP_LOG_ERR,
               "cal: %s missing or stale - run 'hv --hv-bare' with the "
               "hypervisor stopped first", HV_CAL_FILE);
        return 1;
    }
    floor_ticks = ~0ull;
    for (i = 0; i < (unsigned)n; ++i)
        if (bare[i] && bare[i] < floor_ticks) floor_ticks = bare[i];
    if (floor_ticks == ~0ull) {
        sp_log(SP_LOG_ERR, "cal: %s holds no usable reading", HV_CAL_FILE);
        return 1;
    }
    sp_log(SP_LOG_INFO, "cal: native floor %llu, band %llu..%llu ticks",
           floor_ticks, floor_ticks, floor_ticks + HV_CAL_SLACK);
    ceil_ticks = floor_ticks + HV_CAL_SLACK;
    /* Fallback target, used wherever the bare pair cannot be trusted (the hot
     * pass, where it belongs to the boost state by construction, and a base
     * attempt that caught a core still upclocked).  The middle of the envelope
     * is slow enough to be invisible in every state, which is why it is the
     * safe default rather than the optimum. */
    target = floor_ticks + HV_CAL_SLACK / 2;

    {
        char buf[32];
        DWORD got = GetEnvironmentVariableA("HV_TGT", buf, sizeof buf);
        g_target_override = (got && got < sizeof buf) ? atoi(buf) : 0;
    }

    memset(hot_clk, 0, sizeof hot_clk);

    /* Phase 1 - the state a loaded game is in.  Each processor is measured,
     * corrected and only then released: the anchor the driver takes inside the
     * request is sampled on the same core, in the same burned P-state, as the
     * price it is fitted for.  That equality is the whole invariant - without
     * it the exit handler scales from a clock that belongs to the other state
     * and tilts every core by ~238 ticks.  Three rounds: the fit is direct (the
     * price is linear in the credit), the extra rounds only prove it landed. */
    for (round = 0; round < 3; ++round) {
        unsigned need = 0;

        for (i = 0; i < (unsigned)n; ++i) {
            unsigned cpu = ids[i], slot;
            long long med, lo, hi, err;
            DWORD_PTR old;

            if (cpu >= 64) continue;
            if (!(live_mask & (1ull << cpu))) continue;
            if (!hv_measure_pinned(cpu, 1, &med, &lo, &hi, &old)) continue;
            err = 0;
            if (med < (long long)floor_ticks || med > (long long)ceil_ticks)
                ++need;
            /* Always fit to the middle of the native envelope, even when the
             * reading is already inside the band.  A fit that leaves an
             * in-band 68 or 134 where it is locks that edge, and the next 1-2
             * ticks of noise cross it: that is where the 67-tick / "fast"
             * samples came from.  The knot round trip is recorded from
             * credit + price, so price must stay the target for A to be the
             * true exit cost at this u. */
            err = med - (long long)target;
            if (err > HV_CAL_STEP) err = HV_CAL_STEP;
            if (err < -HV_CAL_STEP) err = -HV_CAL_STEP;
            sp_log(need && err ? SP_LOG_WARN : SP_LOG_INFO,
                   "cal hot r=%u cpu=%u med=%lld min=%lld max=%lld -> %+lld",
                   round, cpu, med, lo, hi, err);
            /* Still pinned: the request is handled by this thread on this
             * processor, so the driver's clock sample is this state's. */
            if (!hv_apply(cpu, err, med - err, 1, &res)) {
                SetThreadAffinityMask(GetCurrentThread(), old);
                sp_log(SP_LOG_ERR, "cal: the driver refused a correction");
                return 1;
            }
            SetThreadAffinityMask(GetCurrentThread(), old);
            slot = hv_slot(&res, cpu);
            if (slot < SP_SVM_CPU_SLOTS) {
                hot_clk[cpu] = (unsigned)res.cpu_clk[slot];
                sp_log(SP_LOG_INFO,
                       "cal hot r=%u cpu=%u credit=%llu pref=%llu clk=%llu "
                       "knots=%u uhi=%llu ahi=%llu",
                       round, cpu, res.cpu_credit[slot],
                       res.cpu_price[slot], res.cpu_clk[slot],
                       res.cpu_knots[slot], res.cpu_u_hi[slot],
                       res.cpu_a_hi[slot]);
            }
        }
        if (!need) break;
    }

    /* Every processor needs the boost knot for the affine line to be exact in
     * both states; report a core that never provided one. */
    for (i = 0; i < (unsigned)n; ++i) {
        unsigned cpu = ids[i], slot;

        if (cpu >= 64 || !(live_mask & (1ull << cpu))) continue;
        slot = hv_slot(&res, cpu);
        if (slot < SP_SVM_CPU_SLOTS && !(res.cpu_knots[slot] & 1u))
            sp_log(SP_LOG_WARN, "cal: cpu=%u has no boost knot", cpu);
    }

    /* Phase 2 - the state an idle desktop is in.  The base knot is what makes
     * the fit a line through two measured round trips instead of a ratio
     * extrapolated from one; without it the base price reads ~32 ticks low.
     * A base round often catches a core that is still at boost, so each
     * processor is retried on its own until the driver confirms the knot,
     * with the core idle before every attempt so it can drop to base.
     *
     * The settle is seconds, not milliseconds: phase 1 has just burned every
     * processor and the boost state decays slowly on the package.  A 300 ms
     * pause (the first 0x1001A attempt) still caught 6 of 16 cores at 4.6 GHz
     * and recorded three-quarter states as "base" knots - the samples that
     * later read 138-165.  The idle probe proves the machine reaches the true
     * base clock after ~6 s of quiet, so the fit waits for it. */
    Sleep(5000);
    for (i = 0; i < (unsigned)n; ++i) {
        unsigned cpu = ids[i], slot = SP_SVM_CPU_SLOTS, knots = 0, attempt;
        long long med = 0, lo = 0, hi = 0, err;
        DWORD_PTR old;

        if (cpu >= 64) continue;
        if (!(live_mask & (1ull << cpu))) continue;

        for (attempt = 0; attempt < HV_CAL_BASE_TRIES; ++attempt) {
            long long tgt;
            if (!hv_measure_base(cpu, &med, &lo, &hi, &old)) break;
            /* Fit the native price of *this* state, not the middle of the
             * envelope.  The native CPUID latency on an idle desktop is 118-121
             * ticks (it was 136 at the 3.4 GHz floor and 94 at the boost
             * clock), so a 102-tick fit reads a half-quantum faster than the
             * bare machine in exactly the state a checker tests on - the live
             * probes read 65-71 against a bare 86 before this.  The bare pair
             * measured beside the CPUID samples gives the target without a
             * second hypervisor teardown; a pair below 30 ticks means the core
             * was still upclocked, and then the envelope middle stays the safe
             * answer. */
            tgt = (long long)target;
            if (g_target_override)
                tgt = g_target_override;
            else if (g_pair_base >= HV_NATIVE_BASE_MIN)
                tgt = (g_pair_base * HV_NATIVE_PCT + 50) / 100;
            if (tgt < (long long)floor_ticks) tgt = (long long)floor_ticks;
            if (tgt > (long long)ceil_ticks) tgt = (long long)ceil_ticks;
            err = med - tgt;
            if (err > HV_CAL_STEP) err = HV_CAL_STEP;
            if (err < -HV_CAL_STEP) err = -HV_CAL_STEP;
            sp_log(err ? SP_LOG_WARN : SP_LOG_INFO,
                   "cal base r=%u cpu=%u med=%lld min=%lld max=%lld base=%lld "
                   "tgt=%lld -> %+lld",
                   attempt, cpu, med, lo, hi, g_pair_base, tgt, err);
            if (!hv_apply(cpu, err, med - err, 3, &res)) {
                SetThreadAffinityMask(GetCurrentThread(), old);
                sp_log(SP_LOG_ERR, "cal: the driver refused a correction");
                return 1;
            }
            SetThreadAffinityMask(GetCurrentThread(), old);
            slot = hv_slot(&res, cpu);
            if (slot >= SP_SVM_CPU_SLOTS) continue;
            knots = res.cpu_knots[slot];
            sp_log(SP_LOG_INFO,
                   "cal base r=%u cpu=%u credit=%llu pref=%llu clk=%llu "
                   "knots=%u ulo=%llu alo=%llu",
                   attempt, cpu, res.cpu_credit[slot], res.cpu_price[slot],
                   res.cpu_clk[slot], knots, res.cpu_u_lo[slot],
                   res.cpu_a_lo[slot]);
            /* Done once a sampled base knot exists, the reading is inside the
             * band, the sample really was taken at the base clock (not a core
             * that ramped back up while the loop was busy), and at least one
             * attempt has already warmed the exit path.  The first sample
             * after the long settle is the one that pairs a 3.4 GHz round trip
             * with a 3.7 GHz u, so it never decides the fit on its own. */
            if (attempt >= 1 && (knots & 2u) &&
                med >= (long long)floor_ticks && med <= (long long)ceil_ticks &&
                (!res.cpu_u_hi[slot] ||
                 res.cpu_clk[slot] > res.cpu_u_hi[slot] + 9000u))
                break;
        }
        if (!(knots & 2u))
            sp_log(SP_LOG_WARN,
                   "cal: cpu=%u never sampled a clean base knot (clk=%u hot=%u); "
                   "the boost ratio still carries the base clock",
                   cpu, slot < SP_SVM_CPU_SLOTS ? (unsigned)res.cpu_clk[slot] : 0,
                   hot_clk[cpu]);
    }

    /* Final reading: report every processor, and let the verdict be the lock
     * flag of the empty "finished" request (the driver's contract: locked on
     * success, handed back to the servo on failure). */
    /* Final reading at the base clock: that is the state a checker sees on an
     * idle desktop, and the state this pass has just fitted. */
    bad = 0;
    seen = 0;
    {
        SP_SVM_CREDIT done;
        memset(&done, 0, sizeof done);
        Sleep(80);
        for (i = 0; i < (unsigned)n; ++i) {
            unsigned cpu = ids[i];
            long long med = 0, lo = 0, hi = 0;
            int tries, got = 0, inband = 0;

            if (cpu >= 64) continue;
            if (!(live_mask & (1ull << cpu))) continue;
            /* Three readings, two of them have to be in band.  A single
             * 0.2 ms window can catch a P-state transition or a cold exit
             * path and read 35 ticks off either way; a genuinely mis-fitted
             * core reads out of band in all three. */
            for (tries = 0; tries < 3; ++tries) {
                if (!hv_measure(cpu, 0, &med, &lo, &hi)) break;
                ++got;
                if (med >= (long long)floor_ticks &&
                    med <= (long long)ceil_ticks) {
                    ++inband;
                    if (inband >= 2) break;
                } else {
                    Sleep(30);
                }
            }
            if (got) {
                int ok = inband >= 2 || (got == 1 && inband == 1);

                ++seen;
                if (!ok) ++bad;
                sp_log(ok ? SP_LOG_INFO : SP_LOG_WARN,
                       "cal base cpu=%u med=%lld min=%lld max=%lld "
                       "(%d of %d in band) %s",
                       cpu, med, lo, hi, inband, got, ok ? "ok" : "outside");
            }
        }
        /* Record the state each processor was in for the reading above: the
         * handler keeps the EMA of the exits it has just serviced, so this is
         * the P-state the check measured in, and the credit/knots are what the
         * next exit scales from.  Without it a core that reads off is only an
         * observed number; with it the number can be attributed to a state or
         * to a bad knot. */
        {
            SP_SVM_RESULT st;
            SP_REP srep;

            memset(&st, 0, sizeof st);
            if (sp_chan_hv(SP_HV_STATUS, &st, &srep, 15000)) {
                for (i = 0; i < (unsigned)n; ++i) {
                    unsigned cpu = ids[i], slot;

                    if (cpu >= 64 || !(live_mask & (1ull << cpu))) continue;
                    slot = hv_slot(&st, cpu);
                    if (slot >= SP_SVM_CPU_SLOTS) continue;
                    sp_log(SP_LOG_INFO,
                           "cal state cpu=%u clk=%llu credit=%llu pref=%llu "
                           "knots=%u uhi=%llu ahi=%llu ulo=%llu alo=%llu",
                           cpu, st.cpu_clk[slot], st.cpu_credit[slot],
                           st.cpu_price[slot], st.cpu_knots[slot],
                           st.cpu_u_hi[slot], st.cpu_a_hi[slot],
                           st.cpu_u_lo[slot], st.cpu_a_lo[slot]);
                }
            }
        }
        /* The verdict travels in the lock flag of the empty "finished"
         * request: success locks the fitted credits, failure hands the
         * processors back to the background servo. */
        converged = (seen && !bad);
        done.lock = converged;
        if (!sp_chan_hv_credit(&done, &res, &rep, 15000))
            sp_log(SP_LOG_WARN, "cal: the driver did not take the verdict");
    }

    if (!seen) {
        sp_log(SP_LOG_ERR, "cal: no processor could be sampled");
        return 1;
    }
    if (bad) {
        sp_log(SP_LOG_WARN, "cal: %u of %u processors outside %llu..%llu",
               bad, seen, floor_ticks, ceil_ticks);
        return 1;
    }
    sp_log(SP_LOG_OK, "cal: every processor inside %llu..%llu ticks",
           floor_ticks, ceil_ticks);
    return 0;
}
int sp_cli_main(int argc, char** argv) {
    SP_CTX c;
    const char* action = NULL;
    int i;
    int want_park = -1;         /* -1: keep the persisted mode */
    int hv_sub = 0;             /* SP_HV_PROBE/START/STOP/STATUS */
    uint32_t hv_credit = 0;     /* --hv-tune parameter */
    int hv_tuned = 0;
    int hv_bare = 0, hv_cal = 0;

    if (wants_help(argc, argv)) { usage(); return 0; }
    sp_engine_defaults(&c);
    for (i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (!strcmp(a, "--no-disk")) c.vectors &= ~VEC_DISK;
        else if (!strcmp(a, "--no-firmware")) c.vectors &= ~VEC_FIRMWARE;
        else if (!strcmp(a, "--no-bios-registry")) c.vectors &= ~VEC_BIOSREG;
        else if (!strcmp(a, "--no-biosreg")) c.vectors &= ~VEC_BIOSREG;
        else if (!strcmp(a, "--no-nic")) c.vectors &= ~VEC_NIC;
        else if (!strcmp(a, "--no-gpu")) c.vectors &= ~VEC_GPU;
        else if (!strcmp(a, "--gpu")) c.vectors |= VEC_GPU;
        else if (!strcmp(a, "--no-monitor")) c.vectors &= ~VEC_MONITOR;
        else if (!strcmp(a, "--no-winid")) c.vectors &= ~VEC_WINID;
        else if (!strcmp(a, "--no-volume")) c.vectors &= ~VEC_VOLUME;
        else if (!strcmp(a, "--no-tpm")) c.vectors &= ~VEC_TPM;
        else if (!strcmp(a, "--tpm-quote-key")) c.tpm_quote_key = 1;
        else if (!strcmp(a, "--tpm-clear")) c.tpm_clear = 1;
        else if (!strcmp(a, "--no-extra")) c.vectors &= ~VEC_EXTRA;
        else if (!strcmp(a, "--no-traces")) c.vectors &= ~VEC_TRACES;
        else if (!strcmp(a, "--no-gameids")) c.vectors &= ~VEC_GAMEIDS;
        else if (!strcmp(a, "--no-hostname")) c.vectors &= ~VEC_HOSTNAME;
        else if (!strcmp(a, "--pnp")) {
            c.vectors |= VEC_PNP | VEC_DISK;
            c.kernel = 1;
            c.no_driver = 0;
        }
        else if (!strcmp(a, "--no-pnp")) c.vectors &= ~VEC_PNP;
        else if (!strcmp(a, "--gpt")) c.vectors |= VEC_GPT;
        else if (!strcmp(a, "--no-gpt")) c.vectors &= ~VEC_GPT;
        else if (!strcmp(a, "--no-efi")) c.vectors &= ~VEC_EFI;
        else if (!strcmp(a, "--no-boot")) c.no_boot = 1;
else if (!strcmp(a, "--boot")) {
    c.vectors = VEC_BOOT;
    c.no_boot = 0;
    c.park = 0;
    want_park = 0;
}
        else if (!strcmp(a, "--no-acpi")) c.no_acpi = 1;
        else if (!strcmp(a, "--no-gpu-uuid")) c.no_gpu_uuid = 1;
        else if (!strcmp(a, "--gpu-irp")) sp_gpu_mode = 1;
        else if (!strcmp(a, "--gpu-esc")) sp_gpu_mode = 2;
        else if (!strcmp(a, "--gpu-both")) sp_gpu_mode = 3;
        else if (!strcmp(a, "--hv-probe")) hv_sub = 0;
        else if (!strcmp(a, "--hv-test")) hv_sub = 1;
        else if (!strcmp(a, "--hv-start")) hv_sub = 2;
        else if (!strcmp(a, "--hv-stop")) hv_sub = 3;
        else if (!strcmp(a, "--hv-status")) hv_sub = 4;
        else if (!strcmp(a, "--hv-tune")) {
            if (i + 1 < argc) {
                hv_sub = SP_HV_TUNE;
                hv_credit = (uint32_t)strtoul(argv[++i], NULL, 0);
                hv_tuned = 1;
            }
        }
        else if (!strcmp(a, "--hv-bare")) hv_bare = 1;
        else if (!strcmp(a, "--hv-cal")) hv_cal = 1;
        else if (!strcmp(a, "--winid")) c.vectors = VEC_WINID;
        else if (!strcmp(a, "--stealth")) c.stealth = 1;
        else if (!strcmp(a, "--machine-sid")) { c.machine_sid = 1; c.vectors |= VEC_MACHINE_SID; }
        else if (!strcmp(a, "--volume")) {
            if (i + 1 < argc) {
                strncpy_s(c.volume, sizeof c.volume, argv[++i], _TRUNCATE);
                c.vectors |= VEC_VOLUME;
            }
        }
        else if (!strcmp(a, "--dry-run")) c.dry_run = 1;
        else if (!strcmp(a, "--force")) c.force = 1;
        else if (!strcmp(a, "--verbose") || !strcmp(a, "-v")) c.verbose = 2;
        else if (!strcmp(a, "--quiet") || !strcmp(a, "-q")) sp_log_quiet(1);
        else if (!strcmp(a, "--kernel") || !strcmp(a, "--driver")) {
            c.kernel = 1;
            c.no_driver = 0;
        }
        else if (!strcmp(a, "--no-driver")) {
            c.kernel = 0;
            c.no_driver = 1;
        }
        else if (!strcmp(a, "--park")) { c.park = 1; want_park = 1; }
        else if (!strcmp(a, "--no-park")) { c.park = 0; want_park = 0; }
        else if (!strcmp(a, "--no-ram")) c.no_ram = 1;
        else if (!strcmp(a, "--no-hook")) c.no_hook = 1;
        else if (!strcmp(a, "--usb")) c.disk_usb = 1;
        else if (!strcmp(a, "--allow-resident")) c.allow_resident = 1;
        else if (!strcmp(a, "--new-id")) c.new_id = 1;
        else if (!strcmp(a, "--keep-progress")) c.keep_progress = 1;
        else if (!strcmp(a, "--deep-traces")) c.deep_traces = 1;
        else if (!strcmp(a, "--gui")) return sp_gui_run();
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
        else if (a[0] != '-') {
            if (!action) action = a;
        } else {
            fprintf(stderr, "unknown option: %s\n", a);
            return 2;
        }
    }
    if (!action) { usage(); return 2; }

    /* Every diagnostic action is read-only.  A real apply/cycle/heal/restore
     * may persist the id seed; a dry run must not. */
    sp_id_readonly(c.dry_run ||
        !strcmp(action, "audit") || !strcmp(action, "scan") ||
        !strcmp(action, "verify") || !strcmp(action, "preflight") ||
        !strcmp(action, "residual") || !strcmp(action, "consistency") ||
        !strcmp(action, "status") || !strcmp(action, "stat") ||
        !strcmp(action, "drivers") ||
        !strcmp(action, "dump") || !strcmp(action, "nvdump") ||
        !strcmp(action, "gpuuid") || !strcmp(action, "hv") ||
        !strcmp(action, "selftest") ||
        !strcmp(action, "disarm") ||
        !strcmp(action, "diskprobe") || !strcmp(action, "diskcheck") ||
        !strcmp(action, "diskplan"));

    /* An explicit --park/--no-park changes the persisted mode, so the logon
     * `cycle` and a later bare `preflight` agree with the apply that set it. */
    if (want_park >= 0 && !c.dry_run) {
        c.park = want_park;
        if (!sp_park_mode_set(want_park))
            sp_log(SP_LOG_WARN,
                   "park: cannot %s the mode marker; this process uses the flag "
                   "but cycle/preflight will not", want_park ? "set" : "clear");
    }

    if (!strcmp(action, "selftest")) return sp_engine_selftest() ? 0 : 1;
    if (!strcmp(action, "status")) {
        int ready = sp_driver_ready();
        sp_log(SP_LOG_INFO, "admin: %s", sp_is_admin() ? "yes" : "no");
        if (ready) {
            SP_REP rep;
            memset(&rep, 0, sizeof rep);
            sp_log(SP_LOG_OK,
                   "driver: kernel image loaded and hidden (protocol 0x%08x)",
                   SP_PROTO);
            if (sp_chan_stat(&rep, 2000) && rep.status >= 0)
                sp_log(SP_LOG_INFO,
                       "driver: disk armed=%u tpm armed=%u calls=%u "
                       "queries=%llu patches=%llu",
                       rep.reserved & 1u, (rep.reserved >> 1) & 1u,
                       rep.length,
                       (unsigned long long)rep.physical,
                       (unsigned long long)rep.blocks);
        } else {
            sp_log(SP_LOG_INFO,
                   "driver: not loaded (run an elevated `apply` or `driver`; "
                   "kernel is the default mode)");
        }
        {
            char rv[64];
            if (sp_resident_vehicle(rv, sizeof rv))
                sp_log(SP_LOG_WARN,
                       "vehicle: %s is still resident - the game will ask to "
                       "unload it; reboot before launching", rv);
            if (sp_resident_self(rv, sizeof rv))
                sp_log(SP_LOG_WARN,
                       "module: staged %s is still mapped; run `park` or %s "
                       "before launching", rv,
                       sp_fast_startup()
                           ? "Restart (Fast Startup preserves the kernel across "
                             "Shutdown, so a power cycle will not clear it)"
                           : "reboot");
        }
        (void)sp_driver_conflict_report();
        sp_log(SP_LOG_INFO,
               "journals: disk=%d firmware=%d biosreg=%d nic=%d gpu=%d "
               "monitor=%d winid=%d volume=%d tpm=%d extra=%d hostname=%d "
               "gpt=%d pnp=%d efi=%d boot=%d acpi=%d gpu-uuid=%d",
               sp_journal_exists(JV_DISK), sp_journal_exists(JV_SMBIOS),
               sp_journal_exists(JV_BIOSREG), sp_journal_exists(JV_NIC),
               sp_journal_exists(JV_GPU), sp_journal_exists(JV_MONITOR),
               sp_journal_exists(JV_WINID), sp_journal_exists(JV_VOLUME),
               sp_journal_exists(JV_TPM), sp_journal_exists(JV_EXTRA),
               sp_journal_exists(JV_HOSTNAME), sp_journal_exists(JV_GPT),
               sp_journal_exists(JV_PNP), sp_journal_exists(JV_EFI),
               sp_journal_exists(JV_BOOT), sp_journal_exists(JV_ACPI),
               sp_journal_exists(JV_GPUUUID));
        return 0;
    }
    if (!strcmp(action, "driver")) {
        char dir[MAX_PATH];
        sp_exe_dir(dir, sizeof dir);
        return sp_driver_load(dir, 1, c.park) ? 0 : 1;
    }
    if (!strcmp(action, "disarm")) {
        if (!sp_driver_ready()) {
            sp_log(SP_LOG_WARN, "disarm: no kernel image is answering");
            return 1;
        }
        sp_driver_unload_hint();
        return 0;
    }
    if (!strcmp(action, "park")) {
        int parked = sp_driver_park();
        int bad = sp_disk_park_report();
        if (!parked) return 1;
        /* The image is gone either way; a reverted descriptor is a distinct,
         * non-fatal condition so a caller never reports it as "still mapped". */
        return bad > 0 ? 2 : 0;
    }
    if (!strcmp(action, "rotate")) return sp_engine_rotate(&c) ? 0 : 1;
    if (!strcmp(action, "stat") || !strcmp(action, "dump") ||
        !strcmp(action, "nvdump")) {
        SP_REP rep;
        if (!sp_driver_ready()) {
            sp_log(SP_LOG_WARN,
                   "%s: no kernel image loaded - nothing to show", action);
            return 1;
        }
        memset(&rep, 0, sizeof rep);
        if (!sp_chan_stat(&rep, 2000) || rep.status < 0) {
            sp_log(SP_LOG_ERR, "%s: channel did not answer", action);
            return 1;
        }
        if (!strcmp(action, "stat")) {
            sp_log(SP_LOG_INFO,
                   "disk: armed=%u calls=%u queries=%llu planted=%u patches=%llu "
                   "ok=%u pending=%u errors=%u completions=%u pdo=%u",
                   rep.reserved & 1u, rep.length,
                   (unsigned long long)rep.physical,
                   (unsigned)((rep.reserved >> 16) & 0xFFFFu),
                   (unsigned long long)rep.blocks,
                   (unsigned)(rep.hits & 0xFFFFFFFFu),
                   (unsigned)(rep.hits >> 32),
                   (unsigned)((rep.reserved >> 8) & 0xFF), rep.done,
                   (unsigned)((rep.reserved >> 2) & 0x3Fu));
            sp_log(SP_LOG_INFO, "tpm: armed=%u",
                   (rep.reserved >> 1) & 1u);
            /* The spaceport counters are carried in a fixed slot of the dump
             * blob (see GDUMP_SPACE_OFF in the driver); the REP fields above
             * belong to the disk hook. */
            {
                unsigned char db[4096];
                unsigned dn = sp_chan_dump(db, sizeof db);
                if (dn >= 3048u) {
                    const unsigned* s =
                        (const unsigned*)(const void*)(db + 3008);
                    sp_log(SP_LOG_INFO,
                           "space: hooked=%u calls=%u sysbuf=%u nosysbuf=%u "
                           "patches=%u ok=%u err=%u planted=%u pending=%u "
                           "completions=%u",
                           s[0], s[1], s[2], s[3], s[4], s[5], s[6],
                           s[7], s[8], s[9]);
                }
                if (dn >= 3176u) {
                    const unsigned* s =
                        (const unsigned*)(const void*)(db + 3048);
                    unsigned k;
                    for (k = 0; k < 8u; ++k) {
                        if (!s[k * 4]) continue;
                        sp_log(SP_LOG_INFO,
                               "space code 0x%08x: calls=%u outlen=%u "
                               "patched=%u",
                               s[k * 4], s[k * 4 + 1], s[k * 4 + 2],
                               s[k * 4 + 3]);
                    }
                }
            }
            /* NV control-hook block.  Same DATA slot that `nvdump` reads. */
            {
                unsigned char nb[16384];
                unsigned nn = sp_chan_nvstat(nb, sizeof nb);
                if (nn >= 112u && *(const unsigned*)(const void*)nb ==
                    0x5453564Eu) {
                    const unsigned* s = (const unsigned*)(const void*)nb;
                    sp_log(SP_LOG_INFO,
                           "nv: hooked=%u armed=%u calls=%u patches=%llu "
                           "ok=%u pending=%u errors=%u planted=%u user=%u "
                           "codes=%u samples=%u",
                           s[1], s[2], s[3],
                           (unsigned long long)s[6], s[7], s[10], s[8],
                           s[9], s[12], s[13], s[14]);
                    sp_log(SP_LOG_INFO,
                           "nv esc: hooked=%u calls=%u patches=%u ok=%u "
                           "type0=%u skip=%u stage=0x%02X rva=0x%X "
                           "base=%llX size=0x%X last=0x%X",
                           s[16], s[17], s[18], s[19], s[20], s[21],
                           s[22], s[23],
                           *(const unsigned long long*)(const void*)(nb + 96),
                           s[26], s[27]);
                    {
                        const unsigned* c =
                            (const unsigned*)(const void*)(nb + 160);
                        unsigned k;
                        for (k = 0; k < s[13] && k < 24u; ++k) {
                            if (!c[k * 4]) continue;
                            sp_log(SP_LOG_INFO,
                                   "nv code 0x%08x: calls=%u outlen=%u "
                                   "patched=%u",
                                   c[k * 4], c[k * 4 + 1], c[k * 4 + 2],
                                   c[k * 4 + 3]);
                        }
                    }
                }
            }
        } else if (!strcmp(action, "dump")) {
            unsigned char buf[4096];
            unsigned n = sp_chan_dump(buf, sizeof buf);
            unsigned i;
            if (!n) {
                sp_log(SP_LOG_WARN,
                       "dump: the hook has not captured a disk reply yet");
                return 1;
            }
            sp_log(SP_LOG_INFO, "dump: %u byte(s) from the last query", n);
            for (i = 0; i < n; i += 16) {
                char line[80];
                unsigned k, p = 0;
                p += sprintf_s(line + p, sizeof line - p, "%04x ", i);
                for (k = 0; k < 16 && i + k < n; ++k)
                    p += sprintf_s(line + p, sizeof line - p, "%02x ",
                                   buf[i + k]);
                sp_log(SP_LOG_INFO, "%s", line);
            }
        } else {
            unsigned char nb[16384];
            unsigned n = sp_chan_nvstat(nb, sizeof nb);
            const unsigned* s = (const unsigned*)(const void*)nb;
            char name[64];
            unsigned i, k, off, codes, samples, nlen;
            if (n < 112u || s[0] != 0x5453564Eu) {
                sp_log(SP_LOG_WARN,
                       "nvdump: no NV control diagnostics (hook never armed?)");
                return 1;
            }
            nlen = s[15];
            if (nlen > 48u) nlen = 48u;
            memset(name, 0, sizeof name);
            for (i = 0; i + 1 < nlen && i / 2 < sizeof name - 1; i += 2)
                name[i / 2] = (char)((const unsigned short*)
                    (const void*)(nb + 112))[i / 2];
            sp_log(SP_LOG_INFO,
                   "nv: name=%s hooked=%u armed=%u calls=%u patches=%llu "
                   "ok=%u pending=%u errors=%u planted=%u user=%u "
                   "codes=%u samples=%u",
                   name[0] ? name : "?", s[1], s[2], s[3],
                   (unsigned long long)s[6], s[7], s[10], s[8], s[9], s[12],
                   s[13], s[14]);
            sp_log(SP_LOG_INFO,
                   "nv esc: hooked=%u calls=%u patches=%u ok=%u type0=%u "
                   "skip=%u stage=0x%02X rva=0x%X base=%llX size=0x%X "
                   "last=0x%X",
                   s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23],
                   *(const unsigned long long*)(const void*)(nb + 96),
                   s[26], s[27]);
            codes = s[13];
            if (codes > 24u) codes = 24u;
            for (k = 0; k < codes; ++k) {
                const unsigned* c =
                    (const unsigned*)(const void*)(nb + 160 + k * 16u);
                sp_log(SP_LOG_INFO,
                       "nv code 0x%08x: calls=%u outlen=%u patched=%u",
                       c[0], c[1], c[2], c[3]);
            }
            samples = s[14];
            if (samples > 24u) samples = 24u;
            off = 112u + 48u + 24u * 16u;
            for (i = 0; i < samples && off + 272u <= n; ++i, off += 272u) {
                unsigned code = *(const unsigned*)(const void*)(nb + off);
                unsigned len = *(const unsigned*)(const void*)(nb + off + 4);
                unsigned show = len < 128u ? len : 128u;
                if (len > 256u) len = 256u;
                sp_log(SP_LOG_INFO, "nv sample 0x%08x: len=%u", code, len);
                for (k = 0; k < show; k += 16) {
                    char line[80];
                    unsigned p = 0, j;
                    p += sprintf_s(line + p, sizeof line - p, "%04x ", k);
                    for (j = 0; j < 16 && k + j < show; ++j)
                        p += sprintf_s(line + p, sizeof line - p, "%02x ",
                                       nb[off + 16 + k + j]);
                    sp_log(SP_LOG_INFO, "%s", line);
                }
            }
        }
        return 0;
    }
    if (!strcmp(action, "diskprobe")) return sp_disk_probe_report() ? 0 : 1;
    if (!strcmp(action, "gpuuid")) return sp_gpu_uuid_probe() ? 0 : 1;
    if (!strcmp(action, "hv")) {
        SP_REP rep;
        SP_SVM_RESULT res;
        /* The bare-metal capture is a pure user-mode measurement: it has to be
         * runnable with no driver and no hypervisor at all, so it comes before
         * the channel probe. */
        if (hv_bare) return hv_bare_run();
        if (!sp_driver_ready()) {
            sp_log(SP_LOG_WARN,
                   "hv: no kernel image is answering - load it first");
            return 1;
        }
        if (hv_cal) return hv_cal_run();
        memset(&rep, 0, sizeof rep);
        memset(&res, 0, sizeof res);
        if (!(hv_tuned ? sp_chan_hv_tune(hv_credit, &res, &rep, 15000)
                       : sp_chan_hv((uint32_t)hv_sub, &res, &rep, 15000))) {
            sp_log(SP_LOG_ERR, "hv: channel did not answer");
            return 1;
        }
        sp_log(res.stage == SP_SVM_ST_OK ? SP_LOG_OK :
               res.stage == SP_SVM_ST_NOLIVE ? SP_LOG_INFO : SP_LOG_WARN,
               "svm: stage=0x%02X flags=0x%X exits=%llu cpuid=%llu hlt=%llu "
               "msr=%llu exc=%llu invalid=0x%llX last=0x%llX",
               res.stage, res.flags,
               (unsigned long long)res.exits,
               (unsigned long long)res.cpuid_exits,
               (unsigned long long)res.hlt_exits,
               (unsigned long long)res.msr_exits,
               (unsigned long long)res.exc_exits,
               (unsigned long long)res.invalid,
               (unsigned long long)res.last_exit);
        if (res.stage == SP_SVM_ST_ACTIVE)
            sp_log(SP_LOG_WARN,
                   "svm: the sandbox test needs all processors - run --hv-stop first");
        sp_log(SP_LOG_INFO,
               "svm: cr3=0x%llX efer=0x%llX vm_cr=0x%llX features=0x%llX",
               (unsigned long long)res.host_cr3,
               (unsigned long long)res.host_efer,
               (unsigned long long)res.vm_cr,
               (unsigned long long)res.svm_features);
        if (res.flags & SP_SVM_F_LIVE)
            sp_log(SP_LOG_INFO,
                   "svm: stealth credit=%u avg-comp=%lld cycles/exit",
                   (unsigned)(res.host_flags & 0xFFFFFFFFu),
                   (long long)(int)(unsigned)(res.host_flags >> 32));
        if (res.flags & SP_SVM_F_LIVE) {
            unsigned i, n = (unsigned)res.cpus_total;
            sp_log(SP_LOG_INFO,
                   "svm: calibrate sweeps=%llu auto=%u thread=%u locked=%u",
                   (unsigned long long)res.cal_sweeps,
                   (unsigned)(res.cal_flags & 1u),
                   (unsigned)((res.cal_flags >> 1) & 1u),
                   (unsigned)((res.cal_flags >> 2) & 1u));
            if (n > SP_SVM_CPU_SLOTS) n = SP_SVM_CPU_SLOTS;
            for (i = 0; i < n; ++i)
                sp_log(SP_LOG_INFO,
                       "svm: cal cpu=%u credit=%llu pref=%llu resid=%lld clk=%llu"
                       " meas=%llu tgt=%llu tail=%llu tail0=%llu",
                       res.cpu_index[i],
                       (unsigned long long)res.cpu_credit[i],
                       (unsigned long long)res.cpu_price[i],
                       (long long)res.cpu_resid[i],
                       (unsigned long long)res.cpu_clk[i],
                       (unsigned long long)res.cpu_meas[i],
                       (unsigned long long)res.cpu_tgt[i],
                       (unsigned long long)res.cpu_tail[i],
                       (unsigned long long)res.cpu_tail0[i]);
        }
        if (res.exits || res.cpuid_exits || res.hlt_exits)
            sp_log(SP_LOG_INFO,
                   "svm: cpuid leaf=0x%llX rax=0x%llX rbx=0x%llX "
                   "rcx=0x%llX rdx=0x%llX",
                   (unsigned long long)res.cpuid_leaf,
                   (unsigned long long)res.cpuid_rax,
                   (unsigned long long)res.cpuid_rbx,
                   (unsigned long long)res.cpuid_rcx,
                   (unsigned long long)res.cpuid_rdx);
        sp_log(SP_LOG_INFO, "svm: flags:%s%s%s%s%s%s%s%s%s%s%s",
               (res.flags & SP_SVM_F_SVM) ? " svm" : "",
               (res.flags & SP_SVM_F_SVME) ? " svme-busy" : "",
               (res.flags & SP_SVM_F_NPT) ? " npt" : "",
               (res.flags & SP_SVM_F_HYPERVISOR) ? " hypervisor" : "",
               (res.flags & SP_SVM_F_SVMDIS) ? " svmdis" : "",
               (res.flags & SP_SVM_F_LOCK) ? " lock" : "",
               (res.flags & SP_SVM_F_RAN) ? " ran" : "",
               (res.flags & SP_SVM_F_VMCR) ? " vmcr-restored" : "",
               (res.flags & SP_SVM_F_LIVE) ? " live" : "",
               (res.flags & SP_SVM_F_STOPPED) ? " stopped" : "",
               (res.flags & SP_SVM_F_VMMCALL) ? " vmmcall" : "");
        if (res.host_flags >> 63) {
            static const char* const shape_name[] = {
                "baseline", "dr6/dr7", "efer-no-svme", "cr3-no-pcid",
                "cr4-no-pcide", "rflags-0x2", "no-misc2", "all-excp",
                "cr0-min", "fs/gs-sel",
            };
            unsigned i, n = (unsigned)res.cpus_total;
            if (n > 10) n = 10;
            for (i = 0; i < n; ++i) {
                unsigned r = res.cpu_fail[i] & 0xFFu;
                sp_log(r ? SP_LOG_WARN : SP_LOG_OK,
                       "svm: shape v%u %-13s %s exits=%u last=0x%llX",
                       i, shape_name[i],
                       r == 0 ? "launched"
                              : r == 1 ? "rejected (invalid VMCB)"
                                       : r == 2 ? "incomplete"
                                                : "enable failed",
                       res.cpu_state[i],
                       (unsigned long long)res.cpu_last_exit[i]);
            }
            sp_log(SP_LOG_INFO, "svm: shape accepted mask=0x%llX of %u",
                   (unsigned long long)res.fail_mask, n);
        }
        if (!(res.host_flags >> 63) &&
            (hv_sub >= SP_HV_START || res.cpus_total || res.cpu_mask ||
             res.vmmcall_exits))
            sp_log(SP_LOG_INFO,
                   "svm: live cpus=%llu running=%llu failed=%llu "
                   "mask=0x%llX vmmcall=%llu",
                   (unsigned long long)res.cpus_total,
                   (unsigned long long)res.cpus_running,
                   (unsigned long long)res.cpus_failed,
                   (unsigned long long)res.cpu_mask,
                   (unsigned long long)res.vmmcall_exits);
        if (!(res.host_flags >> 63) && res.fail_mask) {
            unsigned i, n = 0, shown = 0;
            for (i = 0; i < SP_SVM_CPU_SLOTS; ++i)
                if (res.fail_mask & (1ULL << i)) ++n;
            for (i = 0; i < SP_SVM_CPU_SLOTS; ++i) {
                if (!(res.fail_mask & (1ULL << i))) continue;
                if (shown++ == 6) {
                    sp_log(SP_LOG_WARN,
                           "svm: fail ... %u more failed slots", n - 6);
                    break;
                }
                sp_log(SP_LOG_WARN,
                       "svm: fail slot=%u cpu=%u state=%u code=%u detail=%u "
                       "last=0x%llX",
                       i, res.cpu_index[i], res.cpu_state[i],
                       res.cpu_fail[i] & 0xFFFFu, res.cpu_fail[i] >> 16,
                       (unsigned long long)res.cpu_last_exit[i]);
                if ((res.cpu_fail[i] & 0xFFFFu) == 1u) {   /* SP_SVM_FAIL_PIN */
                    unsigned d = res.cpu_fail[i] >> 16;
                    if (d == 1u)
                        sp_log(SP_LOG_WARN,
                               "svm: pin slot=%u index is not an active processor",
                               i);
                    else if (d >= 0x100u)
                        sp_log(SP_LOG_WARN,
                               "svm: pin slot=%u stuck on cpu=%u after the "
                               "affinity set", i, d - 0x100u);
                }
            }
        }
        if (rep.status < 0)
            sp_log(SP_LOG_INFO, "svm: driver status=0x%08X",
                   (unsigned)rep.status);
        return ((res.stage == SP_SVM_ST_OK ||
                 res.stage == SP_SVM_ST_NOLIVE) && rep.status >= 0) ? 0 : 1;
    }
    if (!strcmp(action, "ram")) return sp_disk_ram_refresh(&c) ? 0 : 1;
    if (!strcmp(action, "diskplan")) return sp_disk_plan_report() ? 0 : 1;
    if (!strcmp(action, "diskcheck"))
        return sp_disk_vector_check() ? 1 : 0;
    if (!strcmp(action, "rearm")) return sp_disk_rearm() ? 0 : 1;
    if (!strcmp(action, "audit")) {
        sp_engine_audit_ids();
        sp_unity_id_audit();
        sp_gameids_audit();
        return 0;
    }
    if (!strcmp(action, "scan")) return sp_engine_scan(&c) ? 0 : 1;
    if (!strcmp(action, "verify")) return sp_engine_verify(&c) ? 0 : 1;
    if (!strcmp(action, "preflight")) return sp_engine_preflight(&c) ? 0 : 1;
    if (!strcmp(action, "residual")) {
        sp_engine_residual_report(&c);
        return 0;
    }
    if (!strcmp(action, "drivers")) {
        int n = sp_driver_conflict_report();
        sp_log(n ? SP_LOG_WARN : SP_LOG_OK,
               "drivers: scan complete - %d active conflict(s)", n);
        return 0;
    }
    if (!strcmp(action, "consistency"))
        return sp_engine_consistency_report(&c) ? 1 : 0;
    if (!strcmp(action, "heal")) return sp_engine_heal(&c) ? 0 : 1;
    if (!strcmp(action, "repair")) return sp_engine_repair(&c) ? 0 : 1;
    if (!strcmp(action, "cycle")) return sp_engine_cycle(&c) ? 0 : 1;
    if (!strcmp(action, "install-autostart") || !strcmp(action, "remove-autostart")) {
        char exe[MAX_PATH] = "";
        GetModuleFileNameA(NULL, exe, sizeof exe);
        return sp_autostart_set(!strcmp(action, "remove-autostart"), exe) ? 0 : 1;
    }
    if (!strcmp(action, "restore") || !strcmp(action, "disable"))
        return sp_engine_restore(&c) ? 0 : 1;
    if (!strcmp(action, "apply"))
        return sp_engine_apply(&c) ? 0 : 1;
    fprintf(stderr, "unknown action: %s\n", action);
    usage();
    return 2;
}
