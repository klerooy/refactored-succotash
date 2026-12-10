; _hv_tf.asm - single-step probes used by _hv_probe.exe.
;
; Each helper stores the address of the instruction after CPUID in *expect,
; sets RFLAGS.TF and executes CPUID.  The vectored exception handler compares
; the #DB ExceptionAddress with the stored value.  A hypervisor that emulates
; CPUID without re-injecting the debug trap reports the trap one instruction
; late; that off-by-one is what the probe measures.

.code

public tf_cpuid
tf_cpuid proc
    lea r9, tf_cpuid_after
    mov [rcx], r9
    pushfq
    or qword ptr [rsp], 100h
    popfq
    cpuid
tf_cpuid_after:
    ret
tf_cpuid endp

; MOV SS variant: the MOV-to-SS rule inhibits the debug trap for the
; instruction that follows it, so the #DB belongs at the instruction after
; CPUID.  SS is read before TF is enabled so no setup instruction traps.
public tf_movss_cpuid
tf_movss_cpuid proc
    mov ax, ss
    lea r9, tf_movss_after
    mov [rcx], r9
    pushfq
    or qword ptr [rsp], 100h
    popfq
    mov ss, ax
    cpuid
tf_movss_after:
    ret
tf_movss_cpuid endp

end
