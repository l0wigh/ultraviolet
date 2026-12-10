/* Source commune de hello-x86, hello-x86-g, hello-arm, hello-a64 et hello.exe.
 * Volontairement petite mais avec quelques fonctions, une boucle, une chaîne
 * et un appel libc pour que l'analyse Ghidra ait de quoi travailler. */
#include <stdio.h>
#include <string.h>

static const char *greeting = "Hello, Ultraviolet!";

int add(int a, int b)
{
    return a + b;
}

int factorial(int n)
{
    int r = 1;
    for (int i = 2; i <= n; i++)
        r *= i;
    return r;
}

int count_vowels(const char *s)
{
    int n = 0;
    for (; *s; s++)
        if (strchr("aeiouAEIOU", *s))
            n++;
    return n;
}

int main(int argc, char **argv)
{
    (void)argv;
    printf("%s\n", greeting);
    printf("add(%d, 2) = %d\n", argc, add(argc, 2));
    printf("factorial(5) = %d\n", factorial(5));
    printf("vowels = %d\n", count_vowels(greeting));
    return 0;
}
