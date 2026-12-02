/* Multiboot loaders place the image at 1 MiB, where it runs identity-mapped. */
ENTRY(_start)

SECTIONS
{
	. = 1M;
	__kernel_start = .;
	.text : {
		KEEP(*(.multiboot))
		*(.text.boot)
		*(.text .text.*)
	}
	.rodata : ALIGN(4096) {
		*(.rodata .rodata.*)
	}
	.data : ALIGN(4096) {
		*(.data .data.*)
		*(.got .got.*)
	}
	.bss : ALIGN(4096) {
		__bss_start = .;
		*(.bss .bss.*)
		*(COMMON)
		. = ALIGN(4);
		__bss_end = .;
	}
	__kernel_end = .;
	/DISCARD/ : {
		*(.eh_frame*)
		*(.note*)
		*(.comment)
	}
}
