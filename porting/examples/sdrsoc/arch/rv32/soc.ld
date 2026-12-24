/* SPDX-License-Identifier: MIT */
/* The SDR's soft core: one 256 KB BRAM at 0 holds code, data, stack (loaded whole by the host; no flash, no copy).
 * MMIO at 0x8000_0000 (include/sdrsoc/regs.h). The SoC implements this map. */
OUTPUT_ARCH(riscv)
ENTRY(_start)
MEMORY { RAM (rwx) : ORIGIN = 0x00000000, LENGTH = 256K }
STACK_SIZE = DEFINED(MG_STACK_SIZE) ? MG_STACK_SIZE : 4K;    /* Makefile STACK_BYTES=<bytes> (MDNS=1 builds: 8 KB) */

SECTIONS
{
    .text : {
        KEEP(*(.text.init))
        *(.text.trap)
        *(.text .text.*)
    } > RAM
    .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } > RAM
    .data : {
        . = ALIGN(4);
        *(.data .data.*)
        __global_pointer$ = . + 0x800;
        *(.sdata .sdata.*)
    } > RAM
    /* picolibc keeps errno thread-local: one thread, so the image's own .tdata/.tbss is the TLS block (tp) */
    .tdata : { . = ALIGN(8); __tls_base = .; *(.tdata .tdata.*) } > RAM
    .tbss (NOLOAD) : { *(.tbss .tbss.*) . = ALIGN(8); } > RAM
    .bss (NOLOAD) : {
        . = ALIGN(4);
        __bss_start = .;
        *(.sbss .sbss.* .bss .bss.* COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > RAM
    .stack (NOLOAD) : {
        . = ALIGN(16);
        . += STACK_SIZE;
        __stack_top = .;
    } > RAM
    __ram_end = ORIGIN(RAM) + LENGTH(RAM);
    __heap_start = __stack_top;
    __heap_end = __ram_end;
    /DISCARD/ : { *(.eh_frame .comment .riscv.attributes) }
}
