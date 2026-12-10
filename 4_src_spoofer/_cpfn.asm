; void fn_cpuid(unsigned leaf, unsigned sub, unsigned out[4]);
.code
fn_cpuid proc
    push    rbx
    mov     eax, ecx
    mov     ecx, edx
    cpuid
    mov     dword ptr [r8], eax
    mov     dword ptr [r8+4], ebx
    mov     dword ptr [r8+8], ecx
    mov     dword ptr [r8+12], edx
    pop     rbx
    ret
fn_cpuid endp
end
