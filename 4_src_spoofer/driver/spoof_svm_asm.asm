; spoof_svm_asm.asm - SVM primitives, the B1 sandbox loop and the B2 live loop.
;
; The offsets below are the fixed layout of SVM_CTX in spoof_svm.h.  Keep them
; in sync with that file; the C structure has a compile-time layout check.
;
; Two run loops share the same exit handler:
;   sandbox  - vmload(guest); vmrun; vmsave(guest); vmload(host); handler
;   live     - same, but the guest is the running OS, VMEXIT restores the
;              per-CPU host stack and the handler resumes the guest with the
;              next VMRUN (or devirtualizes the processor on the stop path).
;
; Interrupt policy: the caller masks interrupts (CLI) before writing
; EFER.SVME.  VMRUN sets GIF and loads the guest RFLAGS captured from the
; context, so the guest runs with its own IF.  VMEXIT clears GIF, so the host
; side of the loop and the C handler never take interrupts.  The stop path
; restores the guest RFLAGS last, after EFER.SVME is gone.
;
; VMSAVE/VMLOAD move the hidden state (FS/GS/TR/LDTR, KERNEL_GS_BASE, STAR,
; LSTAR, CSTAR, SFMASK, SYSENTER) that #VMEXIT does not restore on its own.
; The loop therefore VMSAVE(guest) before the handler and VMLOAD(host) before
; the C call, so the handler runs with the host GS base and the guest state is
; preserved for the next VMRUN.

option casemap:none

CTX_VMCB_PA       equ 000h
CTX_HOST_VMCB_PA  equ 008h
CTX_HOST_SAVE_PA  equ 010h
CTX_EXITS         equ 018h
CTX_LAST_EXIT     equ 020h
CTX_STOP          equ 028h
CTX_CPUID_LEAF    equ 030h
CTX_CPUID_RAX     equ 038h
CTX_CPUID_RBX     equ 040h
CTX_CPUID_RCX     equ 048h
CTX_CPUID_RDX     equ 050h
CTX_HLT_EXITS     equ 058h
CTX_MSR_EXITS     equ 060h
CTX_EXC_EXITS     equ 068h
CTX_INVALID       equ 070h
CTX_HOST_CR3      equ 078h
CTX_HOST_EFER     equ 080h
CTX_VMCB_VA       equ 088h
CTX_HOST_FLAGS    equ 090h
CTX_REGS          equ 098h
CTX_NEXT_RIP      equ 110h
CTX_GUEST_RIP     equ 118h
CTX_GUEST_RSP     equ 120h
CTX_CPUID_EXITS   equ 128h
CTX_HOST_RSP      equ 130h
CTX_MODE          equ 138h
CTX_CPU_INDEX     equ 140h
CTX_VMMCALL_EXITS equ 148h
CTX_MSR_READS     equ 150h
CTX_MSR_WRITES    equ 158h
CTX_GUEST_RFLAGS  equ 160h
CTX_NRIPS         equ 168h
CTX_TSC_EXIT      equ 178h
CTX_TSC_OUT       equ 180h
CTX_TSC_ACCUM     equ 188h
CTX_TSC_CREDIT    equ 190h
CTX_TSC_OUTPREV   equ 198h

SV_R15            equ 000h
SV_R14            equ 008h
SV_R13            equ 010h
SV_R12            equ 018h
SV_R11            equ 020h
SV_R10            equ 028h
SV_R9             equ 030h
SV_R8             equ 038h
SV_RDI            equ 040h
SV_RSI            equ 048h
SV_RBP            equ 050h
SV_RBX            equ 058h
SV_RDX            equ 060h
SV_RCX            equ 068h
SV_RAX            equ 070h

VMCB_STATE_RAX    equ 5F8h          ; guest VMCB state.rax (0x400 + 0x1F8)
VMCB_CTL_TSC_OFF  equ 050h          ; guest VMCB control.tsc_offset

MSR_EFER          equ 0C0000080h
EFER_SVME         equ 1000h

.code

extern svm_exit_handler:proc

; u64 svm_read_msr(u32 msr)
svm_read_msr proc
    mov     ecx, ecx            ; zero-extend the 32-bit MSR number
    rdmsr
    shl     rdx, 32
    or      rax, rdx
    ret
svm_read_msr endp

; void svm_write_msr(u32 msr, u64 value)
svm_write_msr proc
    mov     r8, rdx
    mov     ecx, ecx
    mov     eax, r8d
    shr     r8, 32
    mov     edx, r8d
    wrmsr
    ret
svm_write_msr endp

; void svm_cpuid(u32 leaf, u32 sub, u32 out[4])
svm_cpuid proc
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
svm_cpuid endp

; u64 svm_busy_ticks(u32 iters)
; TSC ticks for a fixed dependent add chain.  One add per cycle, four per
; iteration, so the result is (iterations * ~4) core cycles converted to TSC
; ticks: it measures how many TSC ticks one cycle costs RIGHT NOW, which is the
; factor that scales every hypervisor cost on this core (VMRUN/VMEXIT, the
; handler, and native CPUID alike).  Nothing is intercepted here - RDTSC itself
; is not trapped - so calling it does not disturb the guest clock.
svm_busy_ticks proc
    mov     r9d, ecx            ; iteration count
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     r8, rax             ; t0
    xor     eax, eax
busy_loop:
    add     rax, 1
    add     rax, 1
    add     rax, 1
    add     rax, 1
    dec     r9d
    jnz     busy_loop
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    sub     rax, r8
    ret
svm_busy_ticks endp

svm_read_cr0 proc
    mov     rax, cr0
    ret
svm_read_cr0 endp

svm_read_cr2 proc
    mov     rax, cr2
    ret
svm_read_cr2 endp

svm_read_cr3 proc
    mov     rax, cr3
    ret
svm_read_cr3 endp

svm_read_cr4 proc
    mov     rax, cr4
    ret
svm_read_cr4 endp

svm_read_dr6 proc
    mov     rax, dr6
    ret
svm_read_dr6 endp

svm_read_dr7 proc
    mov     rax, dr7
    ret
svm_read_dr7 endp

; u64 svm_read_pat(void)
svm_read_pat proc
    mov     ecx, 277h
    rdmsr
    shl     rdx, 32
    or      rax, rdx
    ret
svm_read_pat endp

; void svm_read_gdt(void* out10) / void svm_read_idt(void* out10)
; Stores the 10-byte GDTR/IDTR pseudo-descriptor (u16 limit, u64 base).
svm_read_gdt proc
    sgdt    [rcx]
    ret
svm_read_gdt endp

svm_read_idt proc
    sidt    [rcx]
    ret
svm_read_idt endp

; void svm_writeeflags(u64 rflags)
svm_writeeflags proc
    push    rcx
    popfq
    ret
svm_writeeflags endp

; void svm_vmsave(u64 vmcb_pa) / void svm_vmload(u64 vmcb_pa)
svm_vmsave proc
    mov     rax, rcx
    vmsave  rax
    ret
svm_vmsave endp

svm_vmload proc
    mov     rax, rcx
    vmload  rax
    ret
svm_vmload endp

; void svm_cli(void) / void svm_sti(void)
svm_cli proc
    cli
    ret
svm_cli endp

svm_sti proc
    sti
    ret
svm_sti endp

svm_stgi proc
    stgi
    ret
svm_stgi endp

; void svm_xmm_save(void* buf) / void svm_xmm_load(void* buf)
; Sixteen-byte aligned buffer holding XMM0-5.  The launch path captures a
; context and then runs C code before the first VMRUN; a guest function whose
; live values sit in the volatile XMM registers must see them unchanged.
svm_xmm_save proc
    movaps  xmmword ptr [rcx], xmm0
    movaps  xmmword ptr [rcx + 10h], xmm1
    movaps  xmmword ptr [rcx + 20h], xmm2
    movaps  xmmword ptr [rcx + 30h], xmm3
    movaps  xmmword ptr [rcx + 40h], xmm4
    movaps  xmmword ptr [rcx + 50h], xmm5
    ret
svm_xmm_save endp

svm_xmm_load proc
    movaps  xmm0, xmmword ptr [rcx]
    movaps  xmm1, xmmword ptr [rcx + 10h]
    movaps  xmm2, xmmword ptr [rcx + 20h]
    movaps  xmm3, xmmword ptr [rcx + 30h]
    movaps  xmm4, xmmword ptr [rcx + 40h]
    movaps  xmm5, xmmword ptr [rcx + 50h]
    ret
svm_xmm_load endp

; void svm_vmmcall(u64 magic)
; Executed on a virtualized processor; the intercept devirtualizes it and
; resumes at the instruction after VMMCALL with the saved GPRs restored.
; R11 is clobbered by the resume path and is not used here.
svm_vmmcall proc
    mov     rax, rcx
    vmmcall
    ret
svm_vmmcall endp

; void svm_shape_stub(void)
; Guest body for the live-shape probe.  The sandbox runs it with the *real*
; CR3, CR0 and segment registers so the VMCB matches what the live launch
; builds, but the code it executes is this harmless three-instruction sequence
; (CPUID is intercepted, HLT is intercepted and ends the run).  Both are
; fixed-length encodings so the probe still works on a CPU whose NextRIP
; support is absent.
svm_shape_stub proc
    mov     eax, 12345678h
    cpuid
    hlt
    ret
svm_shape_stub endp

; int svm_sandbox_run(SVM_CTX* ctx)
;
; Requires interrupts masked and EFER.SVME set.  Returns 1 after the guest
; stopped (HLT or an invalid exit), with EFER.SVME cleared and interrupts still
; masked; the caller resumes through svm_sti().
svm_sandbox_run proc
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rdi, rcx            ; ctx
    push    rdi                 ; [rsp] = ctx for the whole run

SandboxLoop:
    mov     rax, qword ptr [rsp]
    mov     rax, qword ptr [rax + CTX_VMCB_PA]
    vmload  rax
    mov     rax, qword ptr [rsp]
    mov     rax, qword ptr [rax + CTX_VMCB_PA]
    vmrun   rax

    ; #VMEXIT: GIF=0.  RAX, RSP and RIP hold host values again; every other
    ; GPR still holds the guest's value and must be captured before C runs.
    mov     rax, qword ptr [rsp]
    mov     qword ptr [rax + CTX_REGS + SV_R15], r15
    mov     qword ptr [rax + CTX_REGS + SV_R14], r14
    mov     qword ptr [rax + CTX_REGS + SV_R13], r13
    mov     qword ptr [rax + CTX_REGS + SV_R12], r12
    mov     qword ptr [rax + CTX_REGS + SV_R11], r11
    mov     qword ptr [rax + CTX_REGS + SV_R10], r10
    mov     qword ptr [rax + CTX_REGS + SV_R9],  r9
    mov     qword ptr [rax + CTX_REGS + SV_R8],  r8
    mov     qword ptr [rax + CTX_REGS + SV_RDI], rdi
    mov     qword ptr [rax + CTX_REGS + SV_RSI], rsi
    mov     qword ptr [rax + CTX_REGS + SV_RBP], rbp
    mov     qword ptr [rax + CTX_REGS + SV_RBX], rbx
    mov     qword ptr [rax + CTX_REGS + SV_RDX], rdx
    mov     qword ptr [rax + CTX_REGS + SV_RCX], rcx

    ; VMSAVE writes the hidden guest state into the guest VMCB; VMLOAD then
    ; switches the live hidden state to the host before the C handler runs.
    mov     rax, qword ptr [rsp]
    mov     rax, qword ptr [rax + CTX_VMCB_PA]
    vmsave  rax
    mov     rax, qword ptr [rsp]
    mov     rax, qword ptr [rax + CTX_HOST_VMCB_PA]
    vmload  rax

    ; 32 bytes of shadow space for the C handler's home area.  The ctx slot at
    ; [rsp+32] must not be touched by the callee.
    sub     rsp, 32
    mov     rcx, qword ptr [rsp + 32]   ; ctx
    call    svm_exit_handler
    add     rsp, 32
    test    eax, eax
    jnz     SandboxDone

    mov     rax, qword ptr [rsp]
    mov     r15, qword ptr [rax + CTX_REGS + SV_R15]
    mov     r14, qword ptr [rax + CTX_REGS + SV_R14]
    mov     r13, qword ptr [rax + CTX_REGS + SV_R13]
    mov     r12, qword ptr [rax + CTX_REGS + SV_R12]
    mov     r11, qword ptr [rax + CTX_REGS + SV_R11]
    mov     r10, qword ptr [rax + CTX_REGS + SV_R10]
    mov     r9,  qword ptr [rax + CTX_REGS + SV_R9]
    mov     r8,  qword ptr [rax + CTX_REGS + SV_R8]
    mov     rdi, qword ptr [rax + CTX_REGS + SV_RDI]
    mov     rsi, qword ptr [rax + CTX_REGS + SV_RSI]
    mov     rbp, qword ptr [rax + CTX_REGS + SV_RBP]
    mov     rbx, qword ptr [rax + CTX_REGS + SV_RBX]
    mov     rdx, qword ptr [rax + CTX_REGS + SV_RDX]
    mov     rcx, qword ptr [rax + CTX_REGS + SV_RCX]
    jmp     SandboxLoop

SandboxDone:
    ; Reverse SimpleSvm's unload sequence: STGI first (legal while SVME is
    ; set), then clear EFER.SVME with interrupts still masked by the caller.
    stgi
    mov     ecx, MSR_EFER
    rdmsr
    and     eax, 0FFFFEFFFh
    wrmsr

    add     rsp, 8              ; drop the ctx slot
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
svm_sandbox_run endp

; void svm_launch(SVM_CTX* ctx)
;
; Live per-processor launch.  On entry EFER.SVME is set, the guest VMCB has
; been built from the captured context and the host VMCB has been filled by
; VMSAVE.  The first VMRUN resumes the "guest" at ctx->guest_rip with
; ctx->guest_rsp and the ctx->regs GPRs, so the calling thread continues as
; the guest.  This function never returns to its C caller: on the stop path it
; jumps to the guest continuation (after the intercepted VMMCALL).
svm_launch proc
    ; Switch to the per-CPU host stack and reserve a ctx slot above the
    ; 32-byte shadow space.  host_rsp is 16-byte aligned; +0x30 keeps RSP
    ; aligned at the call below.
    mov     rax, qword ptr [rcx + CTX_HOST_RSP]
    mov     rsp, rax
    sub     rsp, 30h
    mov     qword ptr [rsp + 20h], rcx

LiveLoop:
    mov     rdi, qword ptr [rsp + 20h]
    mov     rax, qword ptr [rdi + CTX_VMCB_PA]
    vmload  rax

    ; Last measurable instant before the guest resumes: charge everything the
    ; processor spent outside guest mode since the timestamp taken right after
    ; VMEXIT, plus the credit, to the guest clock by sliding VMCB.TSC_OFFSET.
    ; The guest clock is host TSC plus this offset, so subtracting the exit
    ; makes RDTSC/CPUID/RDTSC read the same delta as on bare metal.
    ;
    ; The very first VMRUN has no exit timestamp yet; skip it and let the
    ; first exit establish the baseline.
    mov     rax, qword ptr [rdi + CTX_TSC_EXIT]
    test    rax, rax
    jz      LiveNoTsc
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     qword ptr [rdi + CTX_TSC_OUT], rax

    ; The credit is owned by the C side: the calibration thread measures what
    ; the guest actually reads and moves it by the miss.  All the assembly does
    ; is apply it - and only for a CPUID, because that is the one exit that
    ; carries an instruction the handler executed on the guest's behalf.  An
    ; MSR/VMMCALL path is a rare OS operation whose visible cost must stay
    ; untouched; a CPUID-sized credit there would only push the guest clock
    ; forward.  The stored value is left alone (the servo needs it between
    ; exits), only the applied one is zeroed.
    xor     ecx, ecx
    cmp     qword ptr [rdi + CTX_LAST_EXIT], 072h
    jne     LiveCreditReady
    mov     rcx, qword ptr [rdi + CTX_TSC_CREDIT]
LiveCreditReady:

    mov     rax, qword ptr [rdi + CTX_TSC_OUT]
    sub     rax, qword ptr [rdi + CTX_TSC_EXIT]
    add     rax, rcx
    add     qword ptr [rdi + CTX_TSC_ACCUM], rax
    mov     rax, qword ptr [rdi + CTX_TSC_ACCUM]
    neg     rax
    mov     rdx, qword ptr [rdi + CTX_VMCB_VA]
    mov     qword ptr [rdx + VMCB_CTL_TSC_OFF], rax
LiveNoTsc:

    ; Restore the guest GPRs.  VMRUN loads RAX, RSP and RIP from the VMCB, so
    ; RAX here is only the VMCB operand; RDI is the ctx pointer and is loaded
    ; last.  RSP stays on the host stack until VMRUN switches it.
    mov     r15, qword ptr [rdi + CTX_REGS + SV_R15]
    mov     r14, qword ptr [rdi + CTX_REGS + SV_R14]
    mov     r13, qword ptr [rdi + CTX_REGS + SV_R13]
    mov     r12, qword ptr [rdi + CTX_REGS + SV_R12]
    mov     r11, qword ptr [rdi + CTX_REGS + SV_R11]
    mov     r10, qword ptr [rdi + CTX_REGS + SV_R10]
    mov     r9,  qword ptr [rdi + CTX_REGS + SV_R9]
    mov     r8,  qword ptr [rdi + CTX_REGS + SV_R8]
    mov     rsi, qword ptr [rdi + CTX_REGS + SV_RSI]
    mov     rbp, qword ptr [rdi + CTX_REGS + SV_RBP]
    mov     rbx, qword ptr [rdi + CTX_REGS + SV_RBX]
    mov     rdx, qword ptr [rdi + CTX_REGS + SV_RDX]
    mov     rcx, qword ptr [rdi + CTX_REGS + SV_RCX]
    mov     rax, qword ptr [rdi + CTX_VMCB_PA]
    mov     rdi, qword ptr [rdi + CTX_REGS + SV_RDI]
    vmrun   rax

    ; #VMEXIT.  Hardware restored the per-CPU host RSP from the HSAVE area.
    ; RAX here holds the host value, not the guest's: the guest RAX lives in
    ; the VMCB.  Use RAX as the ctx scratch so guest RDI/RSI/... are still
    ; intact when they are stored, then use RDX (already saved) for the
    ; VMSAVE/VMLOAD operands.
    ;
    ; First measurable instant of the exit: capture the TSC before anything
    ; else, with only the guest RDX saved to make a register pair available.
    ; Everything after this point is charged to the guest clock, so the fewer
    ; instructions that precede it the tighter the accounting.
    mov     rax, qword ptr [rsp + 20h]      ; rax = ctx
    mov     qword ptr [rax + CTX_REGS + SV_RDX], rdx
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     rdx, qword ptr [rsp + 20h]      ; rdx = ctx (guest RDX is saved)
    mov     qword ptr [rdx + CTX_TSC_EXIT], rax
    mov     rax, qword ptr [rsp + 20h]      ; rax = ctx again

    mov     qword ptr [rax + CTX_REGS + SV_R15], r15
    mov     qword ptr [rax + CTX_REGS + SV_R14], r14
    mov     qword ptr [rax + CTX_REGS + SV_R13], r13
    mov     qword ptr [rax + CTX_REGS + SV_R12], r12
    mov     qword ptr [rax + CTX_REGS + SV_R11], r11
    mov     qword ptr [rax + CTX_REGS + SV_R10], r10
    mov     qword ptr [rax + CTX_REGS + SV_R9],  r9
    mov     qword ptr [rax + CTX_REGS + SV_R8],  r8
    mov     qword ptr [rax + CTX_REGS + SV_RDI], rdi
    mov     qword ptr [rax + CTX_REGS + SV_RSI], rsi
    mov     qword ptr [rax + CTX_REGS + SV_RBP], rbp
    mov     qword ptr [rax + CTX_REGS + SV_RBX], rbx
    mov     qword ptr [rax + CTX_REGS + SV_RCX], rcx

    ; VMSAVE writes the hidden guest state into the guest VMCB; VMLOAD then
    ; switches the live hidden state to the host before the C handler runs.
    ; MASM encodes VMSAVE/VMLOAD with RAX, so move the ctx to RDX (guest RDX
    ; is already saved above) and use RAX for the operand.
    mov     rdx, rax
    mov     rax, qword ptr [rdx + CTX_VMCB_PA]
    vmsave  rax
    mov     rax, qword ptr [rdx + CTX_HOST_VMCB_PA]
    vmload  rax

    ; A CPUID/MSR exit can interrupt a guest function that keeps live values in
    ; the volatile XMM registers, so the host C code must give them back.  The
    ; 0x80 bytes cover the call shadow space at [rsp] and XMM0-5 at [rsp+20h].
    sub     rsp, 80h
    movaps  xmmword ptr [rsp + 20h], xmm0
    movaps  xmmword ptr [rsp + 30h], xmm1
    movaps  xmmword ptr [rsp + 40h], xmm2
    movaps  xmmword ptr [rsp + 50h], xmm3
    movaps  xmmword ptr [rsp + 60h], xmm4
    movaps  xmmword ptr [rsp + 70h], xmm5

    mov     rcx, rdx
    call    svm_exit_handler

    movaps  xmm0, xmmword ptr [rsp + 20h]
    movaps  xmm1, xmmword ptr [rsp + 30h]
    movaps  xmm2, xmmword ptr [rsp + 40h]
    movaps  xmm3, xmmword ptr [rsp + 50h]
    movaps  xmm4, xmmword ptr [rsp + 60h]
    movaps  xmm5, xmmword ptr [rsp + 70h]
    add     rsp, 80h
    test    eax, eax
    jnz     LiveDone
    jmp     LiveLoop

LiveDone:
    ; The handler devirtualized the processor: EFER.SVME is clear, GIF is set,
    ; the guest hidden state is loaded and ctx->guest_rflags/guest_rip/rsp are
    ; final.  Switch to the guest stack, park the guest RFLAGS there, restore
    ; every GPR and pop the flags last: IF only becomes live once RSP, GPRs and
    ; the segment state are already the guest's.  R11 is the jump target and is
    ; the only volatile register not restored (it is not live across the
    ; VMMCALL stub).
    mov     rdi, qword ptr [rsp + 20h]
    mov     r11, qword ptr [rdi + CTX_GUEST_RIP]
    mov     rsp, qword ptr [rdi + CTX_GUEST_RSP]
    push    qword ptr [rdi + CTX_GUEST_RFLAGS]

    mov     r15, qword ptr [rdi + CTX_REGS + SV_R15]
    mov     r14, qword ptr [rdi + CTX_REGS + SV_R14]
    mov     r13, qword ptr [rdi + CTX_REGS + SV_R13]
    mov     r12, qword ptr [rdi + CTX_REGS + SV_R12]
    mov     r10, qword ptr [rdi + CTX_REGS + SV_R10]
    mov     r9,  qword ptr [rdi + CTX_REGS + SV_R9]
    mov     r8,  qword ptr [rdi + CTX_REGS + SV_R8]
    mov     rsi, qword ptr [rdi + CTX_REGS + SV_RSI]
    mov     rbp, qword ptr [rdi + CTX_REGS + SV_RBP]
    mov     rbx, qword ptr [rdi + CTX_REGS + SV_RBX]
    mov     rdx, qword ptr [rdi + CTX_REGS + SV_RDX]
    mov     rcx, qword ptr [rdi + CTX_REGS + SV_RCX]
    mov     rax, qword ptr [rdi + CTX_REGS + SV_RAX]
    mov     rdi, qword ptr [rdi + CTX_REGS + SV_RDI]
    popfq
    jmp     r11
svm_launch endp

end
