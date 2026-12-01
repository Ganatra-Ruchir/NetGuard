.section .multiboot,"a",@progbits
.align 4
.long 0x1badb002
.long 0x00000003
.long -(0x1badb002 + 0x00000003)

.section .text
.code32
.global _start
.type _start,@function
_start:
    cli
    cld
    mov %eax, %edi
    mov %ebx, %esi
    lgdt gdt_pointer
    ljmp $0x08, $segments_ready
segments_ready:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %fs
    mov %ax, %gs
    mov %ax, %ss
    mov $stack_top, %esp
    xor %ebp, %ebp
    sub $8, %esp
    push %esi
    push %edi
    call kernel_main
halt:
    cli
    hlt
    jmp halt
.size _start, .-_start

.global test_interrupt
.type test_interrupt,@function
test_interrupt:
    int $0x30
    ret
.global interrupt_30
.type interrupt_30,@function
interrupt_30:
    pushal
    incl interrupt_count
    popal
    iret
.global timer_interrupt
.type timer_interrupt,@function
timer_interrupt:
    pushal
    incl timer_ticks
    mov $0x20, %al
    outb %al, $0x20
    popal
    iret
.global unexpected_interrupt
.type unexpected_interrupt,@function
unexpected_interrupt:
    cli
    mov $0xf4, %dx
    mov $0x21, %al
    outb %al, %dx
    jmp halt

.section .rodata
.align 8
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
gdt_end:
gdt_pointer:
    .word gdt_end - gdt - 1
    .long gdt

.section .bss
.align 16
stack_bottom:
    .skip 16384
stack_top:
.section .note.GNU-stack,"",@progbits
