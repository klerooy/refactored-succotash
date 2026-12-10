/*
 * _hv_hist2.exe - burst structure of the CPUID round trip, per processor.
 *
 * _hv_hist.exe reports percentiles; this one reports *where* the samples
 * outside 68..136 sit in the run, and what the samples immediately before
 * them looked like.  A P-state jump with a lagging EMA produces a burst of
 * consecutive outliers; a preemption or an accounting glitch produces an
 * isolated one.  The shape decides the fix.
 *
 *   _hv_hist2.exe [samples]
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <intrin.h>

#define HIST_MAX 8192

static long long g_s[HIST_MAX];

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
        unsigned j, fast = 0, slow = 0, shown = 0;
        unsigned runs[64], nruns = 0, cur = 0;

        if (!old) continue;

        for (j = 0; j < 200; ++j) (void)sample_cpuid();

        for (i = 0; i < n; ++i) {
            g_s[i] = sample_cpuid();
            if (g_s[i] < 68) { ++fast; ++cur; }
            else {
                if (cur) { if (nruns < 64) runs[nruns++] = cur; cur = 0; }
                if (g_s[i] > 136) ++slow;
            }
        }
        if (cur && nruns < 64) runs[nruns++] = cur;

        printf("cpu%-2u fast=%u slow=%u runs=%u[", cpu, fast, slow, nruns);
        for (j = 0; j < nruns; ++j) printf("%s%u", j ? "," : "", runs[j]);
        printf("]\n");

        printf("  idx:");
        for (i = 0; i < n && shown < 24; ++i) {
            if (g_s[i] < 68) {
                long long p1 = i ? g_s[i - 1] : 0;
                long long p2 = i > 1 ? g_s[i - 2] : 0;
                printf(" %u:%lld(prev %lld,%lld)", i, g_s[i], p2, p1);
                ++shown;
            }
        }
        printf("\n");
    }
    return 0;
}
