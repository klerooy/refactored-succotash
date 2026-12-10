/*
 * _hv_hist3.exe - two consecutive passes on each core.
 *
 * Pass 1 starts from the idle P-state, exactly like an acceptance histogram.
 * Pass 2 runs immediately after on the same core with no idle gap.  If the
 * outliers of pass 1 are the core ramping under the measurement while the
 * driver's P-state filter lags, pass 2 (already hot) is markedly cleaner.
 *
 *   _hv_hist3.exe [samples]
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <intrin.h>

#define HIST_MAX 8192

static long long g_s[HIST_MAX];

static int cmp_ll(const void* a, const void* b) {
    long long x = *(const long long*)a, y = *(const long long*)b;
    return (x > y) - (x < y);
}

static long long pct(const long long* v, unsigned n, unsigned p) {
    return v[(unsigned long long)(n - 1) * p / 100ull];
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

static void pass(unsigned n, unsigned* fast, unsigned* slow,
                 long long* p10, long long* p50, long long* p90) {
    unsigned i, f = 0, s = 0;
    long long sum = 0;

    for (i = 0; i < n; ++i) {
        g_s[i] = sample_cpuid();
        sum += g_s[i];
    }
    qsort(g_s, n, sizeof(g_s[0]), cmp_ll);
    for (i = 0; i < n; ++i) {
        if (g_s[i] < 68) ++f;
        if (g_s[i] > 136) ++s;
    }
    *fast = f;
    *slow = s;
    *p10 = pct(g_s, n, 10);
    *p50 = pct(g_s, n, 50);
    *p90 = pct(g_s, n, 90);
}

int main(int argc, char** argv) {
    unsigned n = (argc > 1) ? (unsigned)atoi(argv[1]) : 2000u;
    unsigned i, cpu, cnt;

    if (n < 50) n = 50;
    if (n > HIST_MAX) n = HIST_MAX;

    cnt = GetActiveProcessorCount(0);
    if (cnt > 64) cnt = 64;

    for (cpu = 0; cpu < cnt; ++cpu) {
        DWORD_PTR old = SetThreadAffinityMask(GetCurrentThread(),
                                              (DWORD_PTR)1ull << cpu);
        unsigned f1, s1, f2, s2;
        long long a10, a50, a90, b10, b50, b90;

        if (!old) continue;

        for (i = 0; i < 200; ++i) (void)sample_cpuid();
        pass(n, &f1, &s1, &a10, &a50, &a90);
        pass(n, &f2, &s2, &b10, &b50, &b90);
        printf("cpu%-2u p1 fast=%u slow=%u p10=%lld p50=%lld p90=%lld | "
               "p2 fast=%u slow=%u p10=%lld p50=%lld p90=%lld\n",
               cpu, f1, s1, a10, a50, a90, f2, s2, b10, b50, b90);
        fflush(stdout);
    }
    return 0;
}
