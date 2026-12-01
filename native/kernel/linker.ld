OUTPUT_FORMAT(elf32-i386)
ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 1M;
  .multiboot ALIGN(4) : { KEEP(*(.multiboot)) } :text
  .text ALIGN(16) : { *(.text .text.*) } :text
  .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
  . = ALIGN(4K);
  .data : { *(.data .data.*) } :data
  .bss ALIGN(4K) (NOLOAD) : { *(COMMON) *(.bss .bss.*) } :data
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
