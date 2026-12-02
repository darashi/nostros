//! Multiboot entry, the switch to long mode and the interrupt entry stubs.
//!
//! The loader enters `_start` in 32-bit protected mode with paging off. The stub zeroes .bss,
//! identity-maps the first 4 GiB with 2 MiB pages, enables long mode and calls `kernel_main`
//! with the physical address of the Multiboot information.

use core::arch::global_asm;

const STACK_SIZE: usize = 1024 * 1024;

global_asm!(
    r#"
.set MULTIBOOT_MAGIC, 0x1badb002
.set MULTIBOOT_FLAGS, 0x3
.section .multiboot, "a"
.balign 4
.long MULTIBOOT_MAGIC
.long MULTIBOOT_FLAGS
.long -(MULTIBOOT_MAGIC + MULTIBOOT_FLAGS)

.section .bss.boot, "aw", @nobits
.balign 4096
boot_pml4: .skip 4096
boot_pdpt: .skip 4096
boot_pd: .skip 4 * 4096
.balign 16
boot_stack: .skip {stack}
boot_stack_top:

.section .rodata.boot, "a"
.balign 8
boot_gdt:
.quad 0
.quad 0x00af9a000000ffff
.quad 0x00cf92000000ffff
boot_gdtr:
.word boot_gdtr - boot_gdt - 1
.long boot_gdt

.section .text.boot, "ax"
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002, %eax
    jne 9f
    movl %ebx, %esi
    movl $__bss_start, %edi
    movl $__bss_end, %ecx
    subl %edi, %ecx
    shrl $2, %ecx
    xorl %eax, %eax
    rep stosl

    movl $boot_pdpt + 3, boot_pml4
    movl $boot_pd + 3, %eax
    xorl %ecx, %ecx
1:  movl %eax, boot_pdpt(, %ecx, 8)
    addl $4096, %eax
    incl %ecx
    cmpl $4, %ecx
    jne 1b
    xorl %ecx, %ecx
2:  movl %ecx, %eax
    shll $21, %eax
    orl $0x83, %eax
    movl %eax, boot_pd(, %ecx, 8)
    incl %ecx
    cmpl $2048, %ecx
    jne 2b

    movl %cr4, %eax
    orl $0x20, %eax
    movl %eax, %cr4
    movl $boot_pml4, %eax
    movl %eax, %cr3
    movl $0xc0000080, %ecx
    rdmsr
    orl $0x100, %eax
    wrmsr
    movl %cr0, %eax
    orl $0x80000001, %eax
    movl %eax, %cr0
    lgdt boot_gdtr
    ljmp $0x08, $3f
9:  hlt
    jmp 9b

.code64
3:  movl $0x10, %eax
    movl %eax, %ds
    movl %eax, %es
    movl %eax, %ss
    xorl %eax, %eax
    movl %eax, %fs
    movl %eax, %gs
    movabsq $boot_stack_top, %rsp
    movl %esi, %edi
    call kernel_main
4:  cli
    hlt
    jmp 4b

.section .text.interrupts, "ax"
.irp vector, 0,1,2,3,4,5,6,7,9,15,16,18,19,20,22,23,24,25,26,27,28,31
vector_\vector:
    pushq $0
    pushq $\vector
    jmp exception_entry
.endr
.irp vector, 8,10,11,12,13,14,17,21,29,30
vector_\vector:
    pushq $\vector
    jmp exception_entry
.endr
exception_entry:
    movq %rsp, %rdi
    andq $-16, %rsp
    call exception

.irp vector, 32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47
vector_\vector:
    pushq %rdi
    movl $(\vector - 32), %edi
    jmp irq_entry
.endr
irq_entry:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    cld
    call interrupt
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    popq %rdi
    iretq

.global ignored_vector
ignored_vector:
    iretq

.section .rodata.interrupts, "a"
.balign 8
.global vector_entries
vector_entries:
.irp vector, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47
.quad vector_\vector
.endr
"#,
    stack = const STACK_SIZE,
    options(att_syntax)
);
