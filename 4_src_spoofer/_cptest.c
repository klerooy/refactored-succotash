/* _cptest.c - how much of the measured CPUID price is the call shape?
 * No hypervisor needed: inline __cpuid versus a noinline call with the same
 * RDTSC bracket, i.e. what svm_sample_cpuid does from the driver. */
#include <stdio.h>
#include <intrin.h>

__declspec(noinline)
void fn_cpuid(unsigned leaf, unsigned sub, unsigned out[4]) {
    __cpuidex((int*)out, (int)leaf, (int)sub);
}

int main(void) {
    unsigned long long best1 = 0, sum1 = 0, best2 = 0, sum2 = 0;
    unsigned i, r[4];
    for (i = 0; i < 400; ++i) __cpuid(r, 0);
    for (i = 0; i < 4000; ++i) {
        unsigned long long t0, t1, d;
        _ReadWriteBarrier();
        t0 = __rdtsc();
        _ReadWriteBarrier();
        __cpuid(r, 0);
        _ReadWriteBarrier();
        t1 = __rdtsc();
        _ReadWriteBarrier();
        d = t1 - t0;
        if (!best1 || d < best1) best1 = d;
        sum1 += d;
    }
    for (i = 0; i < 4000; ++i) {
        unsigned long long t0, t1, d;
        _ReadWriteBarrier();
        t0 = __rdtsc();
        _ReadWriteBarrier();
        fn_cpuid(0, 0, r);
        _ReadWriteBarrier();
        t1 = __rdtsc();
        _ReadWriteBarrier();
        d = t1 - t0;
        if (!best2 || d < best2) best2 = d;
        sum2 += d;
    }
    printf("inline  min=%llu avg=%llu\n", best1, sum1 / 4000);
    printf("call    min=%llu avg=%llu\n", best2, sum2 / 4000);
    return 0;
}
