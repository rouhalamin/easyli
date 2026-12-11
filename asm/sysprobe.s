# easyli x86_64 Linux System Probe (GAS AT&T syntax)
# Direct Linux kernel syscalls for zero-overhead system & CPU inspection.
# Build: as --64 sysprobe.s -o sysprobe.o && ld sysprobe.o -o easyli-sysprobe
# License: GNU GPLv3

.global _start

.section .bss
    .lcomm sysinfo_buf, 112
    .lcomm uname_buf, 390
    .lcomm ts_buf, 16
    .lcomm out_buf, 256
    .lcomm num_buf, 32

.section .rodata
    hdr_json:   .ascii "{\"arch\":\"x86_64\",\"uptime_s\":"
    hdr_len = . - hdr_json
    mid_ram:    .ascii ",\"total_ram_bytes\":"
    mid_ram_len = . - mid_ram
    mid_free:   .ascii ",\"free_ram_bytes\":"
    mid_free_len = . - mid_free
    mid_procs:  .ascii ",\"procs\":"
    mid_procs_len = . - mid_procs
    mid_mono:   .ascii ",\"monotonic_ns\":"
    mid_mono_len = . - mid_mono
    end_json:   .ascii "}\n"
    end_len = . - end_json

.section .text
_start:
    # sys_sysinfo(struct sysinfo *info) -> syscall 99
    movq    $99, %rax
    leaq    sysinfo_buf(%rip), %rdi
    syscall

    # sys_uname(struct utsname *buf) -> syscall 63
    movq    $63, %rax
    leaq    uname_buf(%rip), %rdi
    syscall

    # sys_clock_gettime(CLOCK_MONOTONIC=1, &ts) -> syscall 228
    movq    $228, %rax
    movq    $1, %rdi
    leaq    ts_buf(%rip), %rsi
    syscall

    # Write JSON prefix
    leaq    hdr_json(%rip), %rsi
    movq    $hdr_len, %rdx
    call    write_bytes

    # sysinfo.uptime (offset 0, 8 bytes)
    movq    sysinfo_buf(%rip), %rax
    call    write_u64

    # totalram (offset 32) * mem_unit (offset 104, 4 bytes)
    leaq    mid_ram(%rip), %rsi
    movq    $mid_ram_len, %rdx
    call    write_bytes
    movq    sysinfo_buf+32(%rip), %rax
    movl    sysinfo_buf+104(%rip), %ecx
    testl   %ecx, %ecx
    jz      1f
    imulq   %rcx, %rax
1:
    call    write_u64

    # freeram (offset 40) * mem_unit
    leaq    mid_free(%rip), %rsi
    movq    $mid_free_len, %rdx
    call    write_bytes
    movq    sysinfo_buf+40(%rip), %rax
    movl    sysinfo_buf+104(%rip), %ecx
    testl   %ecx, %ecx
    jz      2f
    imulq   %rcx, %rax
2:
    call    write_u64

    # procs (offset 96, uint16)
    leaq    mid_procs(%rip), %rsi
    movq    $mid_procs_len, %rdx
    call    write_bytes
    movzwq  sysinfo_buf+96(%rip), %rax
    call    write_u64

    # monotonic_ns = tv_sec * 1e9 + tv_nsec
    leaq    mid_mono(%rip), %rsi
    movq    $mid_mono_len, %rdx
    call    write_bytes
    movq    ts_buf(%rip), %rax
    movq    $1000000000, %rcx
    imulq   %rcx, %rax
    addq    ts_buf+8(%rip), %rax
    call    write_u64

    # Closing brace
    leaq    end_json(%rip), %rsi
    movq    $end_len, %rdx
    call    write_bytes

    # sys_exit(0) -> syscall 60
    movq    $60, %rax
    xorq    %rdi, %rdi
    syscall

# Helper: write %rdx bytes from %rsi to stdout (fd 1)
write_bytes:
    movq    $1, %rax
    movq    $1, %rdi
    syscall
    ret

# Helper: format unsigned 64-bit integer in %rax to stdout
write_u64:
    leaq    num_buf+31(%rip), %rdi
    xorq    %rcx, %rcx
    movq    $10, %rbx
    testq   %rax, %rax
    jnz     .Ldiv_loop
    movb    $'0', (%rdi)
    movq    $1, %rdx
    movq    %rdi, %rsi
    call    write_bytes
    ret
.Ldiv_loop:
    xorq    %rdx, %rdx
    divq    %rbx
    addb    $'0', %dl
    movb    %dl, (%rdi)
    decq    %rdi
    incq    %rcx
    testq   %rax, %rax
    jnz     .Ldiv_loop
    incq    %rdi
    movq    %rdi, %rsi
    movq    %rcx, %rdx
    call    write_bytes
    ret
