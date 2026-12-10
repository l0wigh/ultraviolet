/* Linker script de raw-arm : .text (dont la table de vecteurs) à 0x08000000. */
ENTRY(Reset_Handler)

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 64K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 20K
}

_estack = ORIGIN(RAM) + LENGTH(RAM);    /* 0x20005000 */

SECTIONS
{
    .text 0x08000000 :
    {
        KEEP(*(.isr_vector))            /* vecteurs en premier */
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
    } > FLASH

    .bss (NOLOAD) :
    {
        *(.bss*)
        *(COMMON)
    } > RAM

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.attributes) *(.comment) }
}
