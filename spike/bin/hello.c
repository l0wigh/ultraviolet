#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Petit binaire ELF x86-64 de test pour les spikes de décompilation.
 * Volontairement simple mais non trivial : une chaîne, une boucle,
 * un appel libc et un aiguillage, pour que la décompilation ait
 * quelque chose à montrer (branches, appels, types). */

static int sum_squares(int n) {
	int total = 0;
	for (int i = 1; i <= n; i++) {
		total += i * i;
	}
	return total;
}

static const char *classify(int v) {
	if (v < 0) {
		return "negative";
	} else if (v == 0) {
		return "zero";
	} else if (v < 10) {
		return "small";
	}
	return "large";
}

int main(int argc, char **argv) {
	const char *label = argc > 1 ? argv[1] : "world";
	printf("hello, %s\n", label);

	int n = argc > 2 ? atoi(argv[2]) : 4;
	int result = sum_squares(n);
	printf("sum of squares up to %d = %d (%s)\n", n, result, classify(result));

	if (result > 100) {
		printf("that is a lot\n");
	}

	return result % 7;
}
