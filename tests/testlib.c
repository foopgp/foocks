/* testlib.c - what the tests share: files, expected answers, block list.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "testlib.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint8_t *tl_slurp(const char *dir, const char *name, size_t *len)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        exit(2);
    }
    uint8_t *buf = NULL;
    size_t size = 0, n;
    *len = 0;
    do {
        if (*len == size && !(buf = realloc(buf, size = size ? 2 * size : 65536)))
            abort();
        n = fread(buf + *len, 1, size - *len, f);
        *len += n;
    } while (n > 0);
    fclose(f);
    return buf;
}

static char *text_of(const char *dir, const char *name)
{
    size_t len;
    char *text = (char *)tl_slurp(dir, name, &len);
    if (!(text = realloc(text, len + 1)))
        abort();
    text[len] = 0;
    return text;
}

size_t tl_read_expected(const char *dir, struct tl_expect *out, size_t max)
{
    char *text = text_of(dir, "expected.tsv");
    size_t n = 0;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line && n < max; line = strtok_r(NULL, "\n", &save)) {
        if (*line == '#')
            continue;
        char *f[6] = { 0 };
        char *p = line;
        for (int k = 0; k < 6 && p; k++) {
            f[k] = p;
            p = strchr(p, '\t');
            if (p)
                *p++ = 0;
        }
        if (!f[5] || !fk_fpr_parse(f[1], &out[n].fpr))
            continue;
        snprintf(out[n].label, sizeof out[n].label, "%s", f[0]);
        snprintf(out[n].answer[0], sizeof out[n].answer[0], "%s", f[3]);
        snprintf(out[n].answer[1], sizeof out[n].answer[1], "%s", f[4]);
        out[n].late = !strncmp(f[5], "late.pgp", 8);
        n++;
    }
    free(text);
    return n;
}

size_t tl_read_blocklist(const char *dir, struct fk_fpr *out, size_t max)
{
    char *text = text_of(dir, "blocklist.txt");
    size_t n = 0;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line && n < max; line = strtok_r(NULL, "\n", &save))
        if (*line != '#' && fk_fpr_parse(line, &out[n]))
            n++;
    free(text);
    return n;
}

size_t tl_roots(const struct tl_expect *ex, size_t n, struct fk_fpr *out, size_t max)
{
    size_t k = 0;
    for (size_t i = 0; i < n && k < max; i++)
        if (!strcmp(ex[i].label, "R1") || !strcmp(ex[i].label, "R2"))
            out[k++] = ex[i].fpr;
    return k;
}

const char *tl_want(const struct tl_expect *x, int pgpid_only, bool late)
{
    if (late && !strcmp(x->label, "UNK"))
        return "2"; /* GHOST, its issuer, arrived */
    return x->answer[pgpid_only];
}
