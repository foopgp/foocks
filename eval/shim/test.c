/* test KEYRING: call the Rust shim from C. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

char *fsq_report(const uint8_t *data, size_t len);
void fsq_free(char *s);

int main(int argc, char **argv)
{
    FILE *f = argc == 2 ? fopen(argv[1], "rb") : NULL;
    if (!f)
        return 2;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    rewind(f);
    uint8_t *buf = malloc(n);
    if (!buf || fread(buf, 1, n, f) != (size_t)n)
        return 1;
    char *r = fsq_report(buf, n);
    if (!r)
        return 1;
    fputs(r, stdout);
    fsq_free(r);
    free(buf);
    return 0;
}
