/* Firmware brut Cortex-M3 (Thumb-2) pour tests d'import « Raw Binary ».
 *
 * BASE DE CHARGEMENT : 0x08000000 (flash STM32).
 *   - mot 0 @0x08000000 : SP initial  = 0x20005000 (fin de la RAM 20 Ko)
 *   - mot 1 @0x08000004 : Reset_Handler | 1 (bit Thumb)
 *   - mots 2..15 : handlers d'exceptions (tous Default_Handler sauf SysTick)
 * Le fichier raw-arm.bin n'a ni en-tête ELF ni symboles : il commence
 * directement à la table de vecteurs. Langage Ghidra : ARM:LE:32:Cortex.
 * Compilé avec raw-arm.ld, -nostdlib -ffreestanding, puis objcopy -O binary. */

typedef unsigned int u32;

extern u32 _estack;                 /* défini dans raw-arm.ld */

static volatile u32 tick_count;     /* en RAM (.bss), 0x20000000 */
static volatile u32 result;

void Reset_Handler(void);
void Default_Handler(void);
void SysTick_Handler(void);

/* Table de vecteurs, placée en tête de .text par le linker script. */
__attribute__((section(".isr_vector"), used))
void (*const vector_table[16])(void) = {
    (void (*)(void))&_estack,       /* 0 : SP initial */
    Reset_Handler,                  /* 1 : reset */
    Default_Handler,                /* 2 : NMI */
    Default_Handler,                /* 3 : HardFault */
    Default_Handler,                /* 4 : MemManage */
    Default_Handler,                /* 5 : BusFault */
    Default_Handler,                /* 6 : UsageFault */
    0, 0, 0, 0,                     /* 7-10 : réservés */
    Default_Handler,                /* 11 : SVCall */
    Default_Handler,                /* 12 : DebugMon */
    0,                              /* 13 : réservé */
    Default_Handler,                /* 14 : PendSV */
    SysTick_Handler,                /* 15 : SysTick */
};

__attribute__((noinline)) u32 checksum(const unsigned char *p, u32 n)
{
    u32 s = 0;
    while (n--)
        s = ((s << 1) | (s >> 31)) ^ *p++;
    return s;
}

__attribute__((noinline)) u32 gcd(u32 a, u32 b)
{
    while (b) {
        u32 t = a;
        a = b;
        /* soustractions répétées : évite la division logicielle (libgcc) */
        while (t >= b)
            t -= b;
        b = t;
    }
    return a;
}

void SysTick_Handler(void)
{
    tick_count++;
}

void Default_Handler(void)
{
    for (;;)
        ;
}

int main(void)
{
    /* checksum sur les 64 premiers octets de la flash (la table de vecteurs) */
    result = checksum((const unsigned char *)0x08000000u, 64) ^ gcd(84, 36);
    for (;;)
        ;
}

void Reset_Handler(void)
{
    tick_count = 0;
    main();
}
