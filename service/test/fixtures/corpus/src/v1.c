/* hello-v1 : identique à l'autre version sauf compute() (seule fonction qui diffère). */
#include <stdio.h>

__attribute__((noinline)) int helper(int x)
{
    return x + 7;
}

__attribute__((noinline)) int compute(int x)
{
    return x * 2;
}

__attribute__((noinline)) int other(int x)
{
    int s = 0;
    for (int i = 0; i < x; i++)
        s += helper(i);
    return s;
}

int main(int argc, char **argv)
{
    (void)argv;
    printf("compute = %d\n", compute(argc + 20));
    printf("other = %d\n", other(argc + 5));
    return 0;
}
