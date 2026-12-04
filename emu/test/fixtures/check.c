#include <string.h>
#include <stdio.h>

/* Fonction isolée de test : vérifie strlen puis strcmp, et écrit sur stdout.
   `main` n'est là que pour que la liaison aboutisse : le démon saute
   directement à `check`. */
int check(char *input) {
    if (strlen(input) != 4) return 1;
    if (strcmp(input, "AAAA") != 0) return 2;
    puts("ok");
    return 0;
}

int main(void) {
    return check("AAAA");
}
