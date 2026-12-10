/* _hv_probe.c - guest-side stealth verification for the live SVM handler.
 *
 * Run once with the hypervisor stopped (bare-metal baseline) and again with
 * --hv-start.  What must match:
 *   svm_leaf / svm_feat  - CPUID FN8000_0001.ECX[SVM] and FN8000_000A are
 *                          masked to look like an SVM-disabled processor
 *   hv_leaf              - CPUID 4000_0000 reports no hypervisor
 *   cpuid_avg - base_avg - one #VMEXIT latency the handler has not hidden;
 *                          feed the residual to --hv-tune and re-run
 *   tf_cpuid / tf_movss  - #DB arrives at the instruction after CPUID, as on
 *                          bare metal (delta must be 0)
 */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <intrin.h>

extern void tf_cpuid(unsigned long long* expect);
extern void tf_movss_cpuid(unsigned long long* expect);

static volatile LONG g_hit;
static volatile unsigned long long g_addr;

static LONG CALLBACK db_handler(EXCEPTION_POINTERS* ep) {
    if (ep->ExceptionRecord->ExceptionCode == STATUS_SINGLE_STEP) {
        g_hit = 1;
        g_addr = (unsigned long long)(uintptr_t)
                 ep->ExceptionRecord->ExceptionAddress;
        ep->ContextRecord->EFlags &= ~0x100u;      /* drop TF on resume */
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void run_tf(const char* name, void (*fn)(unsigned long long*)) {
    unsigned long long expect = 0;
    g_hit = 0;
    g_addr = 0;
    fn(&expect);
    printf("tf_%s hit=%d expect=0x%llX addr=0x%llX delta=%lld\n",
           name, (int)g_hit,
           (unsigned long long)expect,
           (unsigned long long)g_addr,
           (long long)g_addr - (long long)expect);
}

/* Signed throughout: when the credit over-hides, the guest clock steps back
 * and a pair reads a small negative number.  Accumulating those into an
 * unsigned sum wraps once per sample, and the average then prints as a ~2^62
 * artefact instead of the true (negative) price. */
static long long g_lo, g_hi;

static void stats_reset(void) { g_lo = 0x7FFFFFFFFFFFFFFFll; g_hi = -0x7FFFFFFFFFFFFFFFll; }

static void stats_take(long long d) {
    if (d < g_lo) g_lo = d;
    if (d > g_hi) g_hi = d;
}

static long long bench_base(int n) {
    int i;
    long long sum = 0;
    unsigned long long t0, t1;
    for (i = 0; i < n; ++i) {
        long long d;
        _ReadWriteBarrier();
        t0 = __rdtsc();
        _ReadWriteBarrier();
        t1 = __rdtsc();
        _ReadWriteBarrier();
        d = (long long)(t1 - t0);
        stats_take(d);
        sum += d;
    }
    return sum / (long long)(unsigned)n;
}

static long long bench_cpuid(int n) {
    int i, r[4];
    long long sum = 0;
    unsigned long long t0, t1;
    for (i = 0; i < n; ++i) {
        long long d;
        _ReadWriteBarrier();
        t0 = __rdtsc();
        _ReadWriteBarrier();
        __cpuid(r, 0);
        _ReadWriteBarrier();
        t1 = __rdtsc();
        _ReadWriteBarrier();
        d = (long long)(t1 - t0);
        stats_take(d);
        sum += d;
    }
    return sum / (long long)(unsigned)n;
}

/* Per-processor cost: the credit is calibrated per core, so every core must
 * land on the same small positive delta.  A core with a negative diff is a
 * calibration bug (guest clock stepping back); a large positive one means the
 * credit for that core is too low. */
static void per_cpu(int n) {
    unsigned i, cnt = GetActiveProcessorCount(0);
    if (cnt > 64) cnt = 64;
    for (i = 0; i < cnt; ++i) {
        DWORD_PTR old = SetThreadAffinityMask(GetCurrentThread(),
                                              (DWORD_PTR)1ull << i);
        unsigned long long b, cp;
        if (!old) continue;
        (void)bench_cpuid(100);
        b = (unsigned long long)bench_base(n);
        stats_reset();
        cp = (unsigned long long)bench_cpuid(n);
        printf("cpu%u base=%llu cpuid=%llu diff=%lld min=%lld max=%lld\n",
               i, b, cp, (long long)cp - (long long)b, g_lo, g_hi);
        SetThreadAffinityMask(GetCurrentThread(), old);
    }
}

int main(void) {
    int r[4], r1[4], rs[4], rf[4], rh[4];
    long long base, cp, diff;
    static const int n = 2000;

    AddVectoredExceptionHandler(1, db_handler);

    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    if (GetActiveProcessorCount(0) > 2)
        SetThreadAffinityMask(GetCurrentThread(), 1ull << 2);

    __cpuid(r, 0);
    __cpuid(r1, 1);
    __cpuid(rs, 0x80000001);
    __cpuid(rf, 0x8000000A);
    __cpuid(rh, 0x40000000);

    printf("cpuid max=0x%X hvbit=%u svm=0x%X svm_leaf=0x%X/0x%X/0x%X/0x%X"
           " svm_feat=0x%X hv_leaf=0x%X\n",
           (unsigned)r[0],
           (unsigned)((r1[2] >> 31) & 1u),
           (unsigned)((rs[2] >> 2) & 1u),
           (unsigned)rf[0], (unsigned)rf[1], (unsigned)rf[2],
           (unsigned)rf[3], (unsigned)rs[2], (unsigned)rh[0]);
    printf("svm_leaf_eax=0x%X svm_leaf_edx=0x%X svm_bit=%u\n",
           (unsigned)rf[0], (unsigned)rf[3],
           (unsigned)((rs[2] >> 2) & 1u));

    /* Warm the CPUID path, then measure back-to-back RDTSC vs CPUID-in-the-
     * middle.  The difference is the hypervisor time the guest can still see. */
    (void)bench_base(200);
    (void)bench_cpuid(200);
    stats_reset();
    base = bench_base(n);
    printf("base min=%lld avg=%lld max=%lld\n", g_lo, base, g_hi);
    stats_reset();
    cp = bench_cpuid(n);
    diff = cp - base;
    printf("cpuid min=%lld avg=%lld max=%lld\n", g_lo, cp, g_hi);
    printf("time base_avg=%lld cpuid_avg=%lld diff=%lld ratio=%.4f\n",
           base, cp, diff,
           base ? (double)cp / (double)base : 0.0);

    /* CPUID masking sanity: an SVM-disabled CPU reports zeros here. */
    printf("stealth svm_bit=%u svm_leaf_lo=0x%X svm_leaf_hi=0x%X hv_leaf=0x%X\n",
           (unsigned)((rs[2] >> 2) & 1u),
           (unsigned)rf[0], (unsigned)rf[3], (unsigned)rh[0]);

    per_cpu(400);

    run_tf("cpuid", tf_cpuid);
    run_tf("movss", tf_movss_cpuid);
    return 0;
}
