/* json.c - reading JSON (RFC 8259), enough for what servers answer.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "json.h"

#include <stdlib.h>
#include <string.h>

struct in {
    const char *p, *end;
};

static void *grow(void *p, size_t size)
{
    void *q = realloc(p, size ? size : 1);
    if (!q)
        abort();
    return q;
}

static void space(struct in *in)
{
    while (in->p < in->end && (*in->p == ' ' || *in->p == '\t' || *in->p == '\n' || *in->p == '\r'))
        in->p++;
}

static bool literal(struct in *in, const char *word)
{
    size_t n = strlen(word);
    if ((size_t)(in->end - in->p) < n || memcmp(in->p, word, n))
        return false;
    in->p += n;
    return true;
}

static int hex4(const char *p)
{
    int v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= c - '0';
        else if (c >= 'a' && c <= 'f')
            v |= c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            v |= c - 'A' + 10;
        else
            return -1;
    }
    return v;
}

static void put_utf8(char *out, size_t *n, unsigned long c)
{
    if (c < 0x80) {
        out[(*n)++] = (char)c;
    } else if (c < 0x800) {
        out[(*n)++] = (char)(0xC0 | c >> 6);
        out[(*n)++] = (char)(0x80 | (c & 0x3F));
    } else if (c < 0x10000) {
        out[(*n)++] = (char)(0xE0 | c >> 12);
        out[(*n)++] = (char)(0x80 | (c >> 6 & 0x3F));
        out[(*n)++] = (char)(0x80 | (c & 0x3F));
    } else {
        out[(*n)++] = (char)(0xF0 | c >> 18);
        out[(*n)++] = (char)(0x80 | (c >> 12 & 0x3F));
        out[(*n)++] = (char)(0x80 | (c >> 6 & 0x3F));
        out[(*n)++] = (char)(0x80 | (c & 0x3F));
    }
}

/* A string, the opening quote already read; NULL if malformed. Never
 * longer than its source up to the closing quote, which bounds it. */
static char *string(struct in *in)
{
    const char *q = in->p;
    while (q < in->end && *q != '"')
        q += *q == '\\' && q + 1 < in->end ? 2 : 1;
    char *out = grow(NULL, (size_t)(q - in->p) + 1);
    size_t n = 0;
    while (in->p < in->end && *in->p != '"') {
        unsigned char c = (unsigned char)*in->p++;
        if (c < 0x20)
            goto bad;
        if (c != '\\') {
            out[n++] = (char)c;
            continue;
        }
        if (in->p == in->end)
            goto bad;
        switch (*in->p++) {
        case '"': out[n++] = '"'; break;
        case '\\': out[n++] = '\\'; break;
        case '/': out[n++] = '/'; break;
        case 'b': out[n++] = '\b'; break;
        case 'f': out[n++] = '\f'; break;
        case 'n': out[n++] = '\n'; break;
        case 'r': out[n++] = '\r'; break;
        case 't': out[n++] = '\t'; break;
        case 'u': {
            if (in->end - in->p < 4)
                goto bad;
            int u = hex4(in->p);
            in->p += 4;
            if (u < 0)
                goto bad;
            unsigned long cp = (unsigned long)u;
            if (u >= 0xD800 && u < 0xDC00) {
                if (in->end - in->p < 6 || in->p[0] != '\\' || in->p[1] != 'u')
                    goto bad;
                int lo = hex4(in->p + 2);
                if (lo < 0xDC00 || lo >= 0xE000)
                    goto bad;
                in->p += 6;
                cp = 0x10000 + ((unsigned long)(u - 0xD800) << 10) + (unsigned long)(lo - 0xDC00);
            } else if (u >= 0xDC00 && u < 0xE000) {
                goto bad;
            }
            if (cp == 0)
                goto bad; /* no NUL inside a C string */
            put_utf8(out, &n, cp);
            break;
        }
        default:
            goto bad;
        }
    }
    if (in->p == in->end)
        goto bad;
    in->p++;
    out[n] = 0;
    return out;
bad:
    free(out);
    return NULL;
}

static bool value(struct in *in, struct fk_json *j, int depth);

static bool array(struct in *in, struct fk_json *j, int depth)
{
    size_t size = 0;
    j->type = FK_JARR;
    space(in);
    if (in->p < in->end && *in->p == ']') {
        in->p++;
        return true;
    }
    for (;;) {
        if (j->n == size)
            j->v = grow(j->v, (size = size ? 2 * size : 8) * sizeof *j->v);
        memset(&j->v[j->n], 0, sizeof *j->v);
        if (!value(in, &j->v[j->n++], depth))
            return false;
        space(in);
        if (in->p < in->end && *in->p == ',') {
            in->p++;
            continue;
        }
        if (in->p < in->end && *in->p == ']') {
            in->p++;
            return true;
        }
        return false;
    }
}

static bool object(struct in *in, struct fk_json *j, int depth)
{
    size_t size = 0;
    j->type = FK_JOBJ;
    space(in);
    if (in->p < in->end && *in->p == '}') {
        in->p++;
        return true;
    }
    for (;;) {
        space(in);
        if (in->p == in->end || *in->p != '"')
            return false;
        in->p++;
        char *key = string(in);
        if (!key)
            return false;
        if (j->n == size) {
            size = size ? 2 * size : 8;
            j->v = grow(j->v, size * sizeof *j->v);
            j->keys = grow(j->keys, size * sizeof *j->keys);
        }
        j->keys[j->n] = key;
        memset(&j->v[j->n], 0, sizeof *j->v);
        j->n++;
        space(in);
        if (in->p == in->end || *in->p != ':')
            return false;
        in->p++;
        if (!value(in, &j->v[j->n - 1], depth))
            return false;
        space(in);
        if (in->p < in->end && *in->p == ',') {
            in->p++;
            continue;
        }
        if (in->p < in->end && *in->p == '}') {
            in->p++;
            return true;
        }
        return false;
    }
}

static bool number(struct in *in, struct fk_json *j)
{
    const char *start = in->p;
    if (in->p < in->end && *in->p == '-')
        in->p++;
    if (in->p == in->end || *in->p < '0' || *in->p > '9')
        return false;
    long long v = 0;
    bool overflow = false;
    while (in->p < in->end && *in->p >= '0' && *in->p <= '9') {
        if (v > (__LONG_LONG_MAX__ - 9) / 10)
            overflow = true;
        else
            v = v * 10 + (*in->p - '0');
        in->p++;
    }
    /* A fraction or an exponent is read past: foocks writes neither. */
    if (in->p < in->end && *in->p == '.') {
        in->p++;
        while (in->p < in->end && *in->p >= '0' && *in->p <= '9')
            in->p++;
    }
    if (in->p < in->end && (*in->p == 'e' || *in->p == 'E')) {
        in->p++;
        if (in->p < in->end && (*in->p == '+' || *in->p == '-'))
            in->p++;
        while (in->p < in->end && *in->p >= '0' && *in->p <= '9')
            in->p++;
    }
    j->type = FK_JNUM;
    j->num = overflow ? __LONG_LONG_MAX__ : (*start == '-' ? -v : v);
    return true;
}

static bool value(struct in *in, struct fk_json *j, int depth)
{
    if (depth > 32)
        return false;
    space(in);
    if (in->p == in->end)
        return false;
    switch (*in->p) {
    case '{': in->p++; return object(in, j, depth + 1);
    case '[': in->p++; return array(in, j, depth + 1);
    case '"':
        in->p++;
        j->type = FK_JSTR;
        return (j->str = string(in)) != NULL;
    case 't': j->type = FK_JBOOL; j->b = true; return literal(in, "true");
    case 'f': j->type = FK_JBOOL; return literal(in, "false");
    case 'n': j->type = FK_JNULL; return literal(in, "null");
    default: return number(in, j);
    }
}

static void clear(struct fk_json *j)
{
    free(j->str);
    for (size_t i = 0; i < j->n; i++) {
        clear(&j->v[i]);
        if (j->keys)
            free(j->keys[i]);
    }
    free(j->v);
    free(j->keys);
}

struct fk_json *fk_json_parse(const char *text, size_t len)
{
    struct in in = { text, text + len };
    struct fk_json *j = grow(NULL, sizeof *j);
    memset(j, 0, sizeof *j);
    bool ok = value(&in, j, 0);
    space(&in);
    if (!ok || in.p != in.end) {
        fk_json_free(j);
        return NULL;
    }
    return j;
}

void fk_json_free(struct fk_json *j)
{
    if (!j)
        return;
    clear(j);
    free(j);
}

const struct fk_json *fk_json_get(const struct fk_json *obj, const char *key)
{
    if (!obj || obj->type != FK_JOBJ)
        return NULL;
    for (size_t i = 0; i < obj->n; i++)
        if (!strcmp(obj->keys[i], key))
            return &obj->v[i];
    return NULL;
}

const char *fk_json_str(const struct fk_json *obj, const char *key)
{
    const struct fk_json *v = fk_json_get(obj, key);
    return v && v->type == FK_JSTR ? v->str : NULL;
}

long long fk_json_num(const struct fk_json *obj, const char *key, long long dflt)
{
    const struct fk_json *v = fk_json_get(obj, key);
    return v && v->type == FK_JNUM ? v->num : dflt;
}
