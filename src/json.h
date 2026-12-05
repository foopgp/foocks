/* json.h - reading JSON: what another server answers (/pks/log,
 * /pks/fingerprints).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef FOOCKS_JSON_H
#define FOOCKS_JSON_H

#include <stdbool.h>
#include <stddef.h>

enum fk_jtype { FK_JNULL, FK_JBOOL, FK_JNUM, FK_JSTR, FK_JARR, FK_JOBJ };

struct fk_json {
    enum fk_jtype type;
    bool b;
    long long num;  /* numbers: their integer part (all foocks writes) */
    char *str;      /* strings, as UTF-8 */
    size_t n;       /* arrays and objects: how many */
    struct fk_json *v;
    char **keys;    /* objects: the keys, in order */
};

/* TEXT of LEN bytes, or NULL if it is not one JSON value (or nests deeper
 * than 32). */
struct fk_json *fk_json_parse(const char *text, size_t len);
void fk_json_free(struct fk_json *j);

/* The member KEY of an object, or NULL. */
const struct fk_json *fk_json_get(const struct fk_json *obj, const char *key);
/* A string member, or NULL when absent or not a string. */
const char *fk_json_str(const struct fk_json *obj, const char *key);
/* A number member, or DFLT. */
long long fk_json_num(const struct fk_json *obj, const char *key, long long dflt);

#endif /* FOOCKS_JSON_H */
