#include <string.h>
#include <stdio.h>

/* Même fonction, côté Windows : imports par IAT (msvcrt). */
__declspec(dllexport) int check(char *input) {
    if (strlen(input) != 4) return 1;
    if (strcmp(input, "AAAA") != 0) return 2;
    puts("ok");
    return 0;
}

int main(void) {
    return check("AAAA");
}
