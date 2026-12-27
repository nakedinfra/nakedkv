/* NakedHyper Guest ABI v1 Linker Script (x86-64 / ARM64)
 * Code RX: 0x00200000 (Cell_Code_Frame) | Data RW: 0x00400000 (Cell_Data_Frame)
 */
ENTRY(_start)
SECTIONS
{
    . = 0x00200000;
    .text : ALIGN(4096) {
        *(.text._start)
        *(.text*)
    }
    .rodata : ALIGN(4096) {
        *(.rodata*)
    }
    . = 0x00400000;
    .data : ALIGN(4096) {
        *(.data*)
    }
    .bss : ALIGN(4096) {
        *(.bss*)
        *(COMMON)
    }
}
