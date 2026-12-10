/*
 * _hv_hist.exe - shape of the CPUID round trip, per processor.
 *
 * The scalar probe only prints min/avg/max, which cannot tell a tight
 * distribution from a tight core plus two outliers.  This one keeps every
 * sample of the exact RDTSC/CPUID/RDTSC pair an anti-cheat uses and prints
 * percentiles, so the visible CPUID price can be compared with the native one
 * as a distribution instead of three numbers.
 *
 * Signed: a credit that over-hides makes the guest clock step back, and the
 * pair then reads a small negative number.  Sorted or averaged as unsigned,
 * those samples land above every real one and turn p99/max into a 2^64
 * artefact; they must stay negative so they sort below the band and show up
 * as "too fast".
 *
 *   _hv_hist.exe [samples]
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <intrin.h>

#define HIST_MAX 8192

static long long g_s[HIST_MAX];

static int cmp_ll(const void* a, const void* b) {
    long long x = *(const long long*)a;
    long long y = *(const long long*)b;
    return (x > y) - (x < y);
}

static long long pct(const long long* v, unsigned n, unsigned p) {
    unsigned long long i = (unsigned long long)(n - 1) * p / 100ull;
    return v[i];
}

static long long sample_cpuid(void) {
    int r[4];
    unsigned long long t0, t1;
    _ReadWriteBarrier();
    t0 = __rdtsc();
    _ReadWriteBarrier();
    __cpuid(r, 0);
    _ReadWriteBarrier();
    t1 = __rdtsc();
    _ReadWriteBarrier();
    (void)r[0];
    return (long long)(t1 - t0);
}

static long long sample_base(void) {
    unsigned long long t0, t1;
    _ReadWriteBarrier();
    t0 = __rdtsc();
    _ReadWriteBarrier();
    t1 = __rdtsc();
    _ReadWriteBarrier();
    return (long long)(t1 - t0);
}

int main(int argc, char** argv) {
    unsigned n = (argc > 1) ? (unsigned)atoi(argv[1]) : 2000u;
    unsigned i, cpu, cnt;
    long long bsum, bmin, bmax;

    if (n < 50) n = 50;
    if (n > HIST_MAX) n = HIST_MAX;

    cnt = GetActiveProcessorCount(0);
    if (cnt > 64) cnt = 64;

    for (cpu = 0; cpu < cnt; ++cpu) {
        DWORD_PTR old = SetThreadAffinityMask(GetCurrentThread(),
                                              (DWORD_PTR)1ull << cpu);
        long long sum = 0, lo, hi;
        unsigned long long fast = 0, slow = 0;
        unsigned j;

        if (!old) continue;

        /* Warm the CPUID path and settle the clock on this core before the
         * samples that matter are taken. */
        for (j = 0; j < 200; ++j) (void)sample_cpuid();

        bsum = 0; bmin = 0x7FFFFFFFFFFFFFFFll; bmax = -0x7FFFFFFFFFFFFFFFll;
        for (j = 0; j < 256; ++j) {
            long long d = sample_base();
            bsum += d;
            if (d < bmin) bmin = d;
            if (d > bmax) bmax = d;
        }

        for (i = 0; i < n; ++i) {
            g_s[i] = sample_cpuid();
            sum += g_s[i];
        }
        qsort(g_s, n, sizeof(g_s[0]), cmp_ll);

        lo = g_s[0];
        hi = g_s[n - 1];
        for (i = 0; i < n; ++i) {
            if (g_s[i] < 68) ++fast;
            if (g_s[i] > 136) ++slow;
        }

        printf("cpu%-2u base=%lld bmin=%lld bmax=%lld n=%u "
               "min=%lld p01=%lld p10=%lld p50=%lld avg=%lld p90=%lld p99=%lld max=%lld "
               "fast=%llu slow=%llu\n",
               cpu, bsum / 256, bmin, bmax, n,
               lo, pct(g_s, n, 1), pct(g_s, n, 10), pct(g_s, n, 50),
               sum / (long long)n, pct(g_s, n, 90), pct(g_s, n, 99), hi,
               fast, slow);

        SetThreadAffinityMask(GetCurrentThread(), old);
    }
    return 0;
}
