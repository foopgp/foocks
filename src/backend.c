/* backend.c - where the certificates themselves live (SPEC.md § 7).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * certd follows draft-nwjw-openpgp-cert-d-00: one binary certificate per
 * file, ${DIR}/<first two hex digits>/<the others>, lowercase; writers
 * hold flock(2) on ${DIR}/writelock and replace a file by rename(2).
 *
 * keybox follows GnuPG 2.4's kbx/keybox-blob.c: a first blob, then one
 * OpenPGP blob per certificate (version 1, 20-byte fingerprints: foocks
 * keeps version 4 keys only), each ending with the SHA-1 of the rest.
 * Writers hold GnuPG's lock file, FILE.lock ("%10d\n<node>\n", made with
 * O_EXCL as GnuPG does where hard links fail), and replace the file by
 * rename(2), the previous one kept as FILE~. Blobs that are not OpenPGP
 * (gpgsm's X.509) are written back as they were.
 */
#include "backend.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

enum kind { SQLITE, CERTD, KEYBOX };

struct blob {
    struct fk_fpr fpr; /* len 0: a blob foocks does not manage */
    uint8_t *raw;      /* the whole blob, when not managed */
    size_t raw_len;
    uint8_t *data;     /* the certificate, when managed */
    size_t len;
};

struct fk_backend {
    enum kind kind;
    char path[4096];
    int lock_fd;  /* certd: writelock */
    bool locked;  /* keybox: FILE.lock is ours */
    struct blob *blobs;
    size_t n, size;
    bool dirty;
    uint32_t created; /* keybox: the first blob's creation time */
};

static void set_err(char *err, size_t errlen, const char *what, const char *path)
{
    snprintf(err, errlen, "%s %s: %s", what, path, strerror(errno));
}

struct fk_backend *fk_backend_open(const char *location, char *index, size_t indexlen,
                                   char *err, size_t errlen)
{
    struct fk_backend *b = calloc(1, sizeof *b);
    if (!b)
        abort();
    b->lock_fd = -1;
    const char *path;
    if (!strncmp(location, "sqlite:", 7)) {
        b->kind = SQLITE, path = location + 7;
        snprintf(index, indexlen, "%s", path);
    } else if (!strncmp(location, "certd:", 6)) {
        b->kind = CERTD, path = location + 6;
        snprintf(index, indexlen, "%s/_foocks.sqlite", path);
        if (mkdir(path, 0755) && errno != EEXIST) {
            set_err(err, errlen, "cannot create", path);
            free(b);
            return NULL;
        }
    } else if (!strncmp(location, "keybox:", 7)) {
        b->kind = KEYBOX, path = location + 7;
        snprintf(index, indexlen, "%s.foocks.sqlite", path);
    } else {
        snprintf(err, errlen, "store '%s': expected sqlite:PATH, certd:DIR or keybox:FILE", location);
        free(b);
        return NULL;
    }
    if (!*path || strlen(path) >= sizeof b->path - 64) {
        snprintf(err, errlen, "store '%s': bad path", location);
        free(b);
        return NULL;
    }
    snprintf(b->path, sizeof b->path, "%s", path);
    return b;
}

static void blobs_clear(struct fk_backend *b)
{
    for (size_t i = 0; i < b->n; i++) {
        free(b->blobs[i].raw);
        free(b->blobs[i].data);
    }
    free(b->blobs);
    b->blobs = NULL;
    b->n = b->size = 0;
    b->dirty = false;
}

void fk_backend_close(struct fk_backend *b)
{
    if (!b)
        return;
    fk_backend_unlock(b);
    free(b);
}

bool fk_backend_separate(const struct fk_backend *b)
{
    return b->kind != SQLITE;
}

/* ----- bits ----- */

static void sha(const char *md, const uint8_t *data, size_t len, uint8_t *out)
{
    unsigned int n = 0;
    if (!EVP_Digest(data, len, out, &n, EVP_get_digestbyname(md), NULL))
        abort();
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void hex(const struct fk_fpr *f, char *out)
{
    for (size_t i = 0; i < f->len; i++)
        sprintf(out + 2 * i, "%02x", f->b[i]);
}

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    uint8_t *buf = NULL;
    size_t size = 0, n;
    *len = 0;
    do {
        if (*len == size && !(buf = realloc(buf, size = size ? 2 * size : 65536)))
            abort();
        n = fread(buf + *len, 1, size - *len, f);
        *len += n;
    } while (n > 0);
    bool bad = ferror(f);
    fclose(f);
    if (bad) {
        free(buf);
        return NULL;
    }
    return buf;
}

/* Write DATA to a new file in DIR, then rename it to PATH. */
static bool replace(const char *dir, const char *path, const uint8_t *data, size_t len,
                    const char *prefix)
{
    char tmp[4200];
    snprintf(tmp, sizeof tmp, "%s/%s.XXXXXX", dir, prefix);
    int fd = mkstemp(tmp);
    if (fd < 0)
        return false;
    bool ok = true;
    for (size_t off = 0; ok && off < len;) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR)
            continue;
        ok = w > 0;
        off += ok ? (size_t)w : 0;
    }
    ok = ok && !fchmod(fd, 0644) && !fsync(fd);
    ok = !close(fd) && ok;
    if (ok && !rename(tmp, path))
        return true;
    unlink(tmp);
    return false;
}

/* One OpenPGP packet of DATA at *OFF: its tag, body and body length. */
static bool packet(const uint8_t *d, size_t len, size_t *off, int *tag, size_t *body, size_t *blen)
{
    size_t p = *off;
    if (p >= len || !(d[p] & 0x80))
        return false;
    uint8_t h = d[p++];
    size_t n;
    if (h & 0x40) { /* new format */
        *tag = h & 0x3f;
        if (p >= len)
            return false;
        if (d[p] < 192) {
            n = d[p++];
        } else if (d[p] < 224) {
            if (p + 1 >= len)
                return false;
            n = (size_t)((d[p] - 192) << 8) + d[p + 1] + 192;
            p += 2;
        } else if (d[p] == 255) {
            if (p + 4 >= len)
                return false;
            n = get32(d + p + 1);
            p += 5;
        } else {
            return false; /* partial lengths: never in a certificate */
        }
    } else { /* old format */
        *tag = (h >> 2) & 0x0f;
        int lt = h & 3;
        if (lt == 3)
            return false;
        size_t k = (size_t)1 << lt;
        if (p + k > len)
            return false;
        n = 0;
        for (size_t i = 0; i < k; i++)
            n = n << 8 | d[p + i];
        p += k;
    }
    if (n > len - p)
        return false;
    *body = p;
    *blen = n;
    *off = p + n;
    return true;
}

/* A version 4 key's fingerprint: SHA-1 of 0x99, the length, the body. */
static bool v4_fpr(const uint8_t *body, size_t n, uint8_t *out)
{
    if (!n || body[0] != 4 || n > 0xffff)
        return false;
    uint8_t *buf = malloc(n + 3);
    if (!buf)
        abort();
    buf[0] = 0x99, buf[1] = (uint8_t)(n >> 8), buf[2] = (uint8_t)n;
    memcpy(buf + 3, body, n);
    sha("SHA1", buf, n + 3, out);
    free(buf);
    return true;
}

/* ----- keybox ----- */

/* DATA without what GnuPG 2.4 cannot read: a signature packet of a version
 * other than 3, 4 or 5 makes it refuse the whole certificate ("packet(2)
 * with unknown version 6"), so a version 6 certification on a version 4
 * certificate would hide the certificate from gpg. The index keeps the
 * whole certificate. */
static uint8_t *gpg_readable(const uint8_t *d, size_t len, size_t *out_len)
{
    uint8_t *out = malloc(len ? len : 1);
    if (!out)
        abort();
    size_t off = 0, n = 0, body, blen;
    int tag;
    while (off < len) {
        size_t start = off;
        if (!packet(d, len, &off, &tag, &body, &blen)) {
            free(out);
            return NULL;
        }
        if (tag == 2 && blen && d[body] != 3 && d[body] != 4 && d[body] != 5)
            continue;
        memcpy(out + n, d + start, off - start);
        n += off - start;
    }
    *out_len = n;
    return out;
}

static void put32(uint8_t **p, uint32_t v)
{
    (*p)[0] = (uint8_t)(v >> 24), (*p)[1] = (uint8_t)(v >> 16), (*p)[2] = (uint8_t)(v >> 8), (*p)[3] = (uint8_t)v;
    *p += 4;
}

static void put16(uint8_t **p, uint16_t v)
{
    (*p)[0] = (uint8_t)(v >> 8), (*p)[1] = (uint8_t)v;
    *p += 2;
}

/* The OpenPGP blob of one certificate, as GnuPG makes it (version 1). */
static uint8_t *kbx_blob(const uint8_t *img, size_t len, size_t *out_len)
{
    size_t nkeys = 0, nuids = 0, nsigs = 0, off = 0, body, blen;
    int tag;
    while (off < len) {
        if (!packet(img, len, &off, &tag, &body, &blen))
            return NULL;
        nkeys += tag == 6 || tag == 14;
        nuids += tag == 13;
        nsigs += tag == 2;
    }
    if (!nkeys || nkeys > 0xffff || nuids > 0xffff || nsigs > 0xffff)
        return NULL;
    size_t head = 4 + 1 + 1 + 2 + 4 + 4 + 2 + 2 + nkeys * 28 + 2 + 2 + 2 + nuids * 12 + 2 + 2 + nsigs * 4
                  + 1 + 1 + 2 + 4 + 4 + 4 + 4;
    size_t total = head + len + 20;
    if (total > 0xffffffffu)
        return NULL;
    uint8_t *blob = calloc(1, total), *p = blob;
    if (!blob)
        abort();
    put32(&p, (uint32_t)total);
    *p++ = 2; /* OpenPGP */
    *p++ = 1; /* version 1: 20-byte fingerprints */
    put16(&p, 0);
    put32(&p, (uint32_t)head);
    put32(&p, (uint32_t)len);
    put16(&p, (uint16_t)nkeys);
    put16(&p, 28);
    off = 0;
    size_t uid_at = 0;
    uint8_t *uids = blob + 4 + 1 + 1 + 2 + 4 + 4 + 2 + 2 + nkeys * 28 + 2 + 2 + 2;
    while (off < len) {
        packet(img, len, &off, &tag, &body, &blen);
        if (tag == 6 || tag == 14) {
            uint8_t fpr[32];
            if (!v4_fpr(img + body, blen, fpr)) {
                free(blob);
                return NULL;
            }
            memcpy(p, fpr, 20);
            p += 20;
            put32(&p, (uint32_t)(p - blob - 8)); /* the key ID: the fingerprint's last 8 bytes */
            put16(&p, 0);
            put16(&p, 0);
        } else if (tag == 13) {
            uint8_t *u = uids + 12 * uid_at++;
            put32(&u, (uint32_t)(head + body));
            put32(&u, (uint32_t)blen);
            put16(&u, 0);
            *u++ = 0;
            *u++ = 0;
        }
    }
    put16(&p, 0); /* no serial number */
    put16(&p, (uint16_t)nuids);
    put16(&p, 12);
    p += 12 * nuids;
    put16(&p, (uint16_t)nsigs);
    put16(&p, 4);
    p += 4 * nsigs; /* 0: not checked */
    p += 4;         /* ownertrust, validity, reserved */
    put32(&p, 0);   /* recheck after */
    put32(&p, 0);   /* newest timestamp */
    put32(&p, (uint32_t)time(NULL));
    put32(&p, 0); /* no reserved space */
    memcpy(p, img, len);
    sha("SHA1", blob, total - 20, blob + total - 20);
    *out_len = total;
    return blob;
}

static void blobs_add(struct fk_backend *b, struct blob x)
{
    if (b->n == b->size) {
        b->size = b->size ? 2 * b->size : 256;
        if (!(b->blobs = realloc(b->blobs, b->size * sizeof *b->blobs)))
            abort();
    }
    b->blobs[b->n++] = x;
}

static bool kbx_read(struct fk_backend *b, char *err, size_t errlen)
{
    size_t len;
    uint8_t *d = read_file(b->path, &len);
    b->created = (uint32_t)time(NULL);
    if (!d) {
        if (errno == ENOENT)
            return true;
        set_err(err, errlen, "cannot read", b->path);
        return false;
    }
    bool ok = true;
    for (size_t off = 0; off + 5 <= len;) {
        uint32_t n = get32(d + off);
        if (n < 5 || n > len - off) {
            snprintf(err, errlen, "%s: damaged keybox at byte %zu", b->path, off);
            ok = false;
            break;
        }
        const uint8_t *blob = d + off;
        int type = blob[4];
        if (type == 1 && n >= 20) {
            b->created = get32(blob + 16);
        } else if (type == 2 && n >= 20 + 20) {
            uint32_t koff = get32(blob + 8), klen = get32(blob + 12);
            if (koff > n || klen > n - koff) {
                snprintf(err, errlen, "%s: damaged OpenPGP blob at byte %zu", b->path, off);
                ok = false;
                break;
            }
            /* The fingerprint from the key itself, not from the table. */
            size_t p = 0, body, blen;
            int tag;
            struct blob x = { 0 };
            if (packet(blob + koff, klen, &p, &tag, &body, &blen) && tag == 6
                && v4_fpr(blob + koff + body, blen, x.fpr.b)) {
                x.fpr.len = 20;
                if (!(x.data = malloc(klen ? klen : 1)))
                    abort();
                memcpy(x.data, blob + koff, klen);
                x.len = klen;
            } else { /* not ours to judge (v5, damaged...): kept as it is */
                if (!(x.raw = malloc(n)))
                    abort();
                memcpy(x.raw, blob, n);
                x.raw_len = n;
            }
            blobs_add(b, x);
        } else if (type != 0) { /* X.509 and others: kept as they are */
            struct blob x = { 0 };
            if (!(x.raw = malloc(n)))
                abort();
            memcpy(x.raw, blob, n);
            x.raw_len = n;
            blobs_add(b, x);
        }
        off += n;
    }
    free(d);
    return ok;
}

static bool kbx_write(struct fk_backend *b, char *err, size_t errlen)
{
    size_t cap = 1 << 20, len = 0;
    uint8_t *out = malloc(cap);
    if (!out)
        abort();
    uint8_t *p = out;
    put32(&p, 32);
    *p++ = 1; /* first blob */
    *p++ = 1;
    put16(&p, 2); /* used for OpenPGP */
    memcpy(p, "KBXf", 4);
    p += 4;
    put32(&p, 0);
    put32(&p, b->created);
    put32(&p, (uint32_t)time(NULL)); /* last maintenance run */
    put32(&p, 0);
    put32(&p, 0);
    len = 32;
    for (size_t i = 0; i < b->n; i++) {
        uint8_t *blob = b->blobs[i].raw, *made = NULL;
        size_t n = b->blobs[i].raw_len;
        if (!blob) {
            made = kbx_blob(b->blobs[i].data, b->blobs[i].len, &n);
            if (!made) {
                snprintf(err, errlen, "%s: a certificate cannot go into a keybox", b->path);
                free(out);
                return false;
            }
            blob = made;
        }
        if (len + n > cap) {
            while (len + n > cap)
                cap *= 2;
            if (!(out = realloc(out, cap)))
                abort();
        }
        memcpy(out + len, blob, n);
        len += n;
        free(made);
    }

    char dir[4096], bak[4200];
    snprintf(dir, sizeof dir, "%s", b->path);
    char *slash = strrchr(dir, '/');
    if (slash)
        *slash = 0;
    else
        snprintf(dir, sizeof dir, ".");
    snprintf(bak, sizeof bak, "%s~", b->path);
    unlink(bak);
    if (link(b->path, bak) && errno != ENOENT) {
        /* no backup where hard links fail: go on */
    }
    bool ok = replace(dir, b->path, out, len, ".#foocks");
    if (!ok)
        set_err(err, errlen, "cannot write", b->path);
    free(out);
    return ok;
}

/* GnuPG's lock: FILE.lock, "%10d\n<nodename>\n". */
static bool kbx_lock(struct fk_backend *b, char *err, size_t errlen)
{
    char lock[4200];
    snprintf(lock, sizeof lock, "%s.lock", b->path);
    struct utsname u;
    const char *node = uname(&u) ? "unknown" : u.nodename;
    for (int tries = 0; tries < 50; tries++) {
        int fd = open(lock, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd >= 0) {
            char s[300];
            int n = snprintf(s, sizeof s, "%10d\n%s\n", (int)getpid(), node);
            bool ok = write(fd, s, (size_t)n) == n;
            ok = !close(fd) && ok;
            if (!ok) {
                unlink(lock);
                set_err(err, errlen, "cannot write", lock);
                return false;
            }
            b->locked = true;
            return true;
        }
        if (errno != EEXIST) {
            set_err(err, errlen, "cannot create", lock);
            return false;
        }
        /* Held: by a process that is gone, on this machine? */
        size_t len;
        char *held = (char *)read_file(lock, &len);
        if (held && len >= 11) {
            int pid = atoi(held);
            char *nl = memchr(held + 11, '\n', len - 11);
            bool here = nl && (size_t)(nl - (held + 11)) == strlen(node) && !memcmp(held + 11, node, strlen(node));
            if (pid > 0 && here && kill(pid, 0) && errno == ESRCH) {
                free(held);
                unlink(lock);
                continue;
            }
        }
        free(held);
        struct timespec ts = { 0, 100 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    snprintf(err, errlen, "%s.lock: held by another program", b->path);
    return false;
}

/* ----- certd ----- */

static void certd_path(const struct fk_backend *b, const struct fk_fpr *f, char *dir, size_t dlen, char *file,
                       size_t flen)
{
    char h[65];
    hex(f, h);
    snprintf(dir, dlen, "%s/%.2s", b->path, h);
    snprintf(file, flen, "%s/%.2s/%s", b->path, h, h + 2);
}

static void certd_tag(const struct stat *st, uint8_t *tag, size_t *taglen)
{
    int64_t v[4] = { (int64_t)st->st_ino, (int64_t)st->st_size, (int64_t)st->st_mtim.tv_sec,
                     (int64_t)st->st_mtim.tv_nsec };
    memcpy(tag, v, sizeof v);
    *taglen = sizeof v;
}

static bool hexpart(const char *s, size_t n, uint8_t *out)
{
    for (size_t i = 0; i < n; i += 2) {
        int hi = s[i], lo = s[i + 1];
        if (!((hi >= '0' && hi <= '9') || (hi >= 'a' && hi <= 'f')) || !((lo >= '0' && lo <= '9') || (lo >= 'a' && lo <= 'f')))
            return false;
        hi = hi <= '9' ? hi - '0' : hi - 'a' + 10;
        lo = lo <= '9' ? lo - '0' : lo - 'a' + 10;
        out[i / 2] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

static bool certd_scan(struct fk_backend *b, fk_backend_cb cb, void *ctx)
{
    DIR *top = opendir(b->path);
    if (!top)
        return errno == ENOENT;
    for (struct dirent *d; (d = readdir(top));) {
        uint8_t first;
        if (strlen(d->d_name) != 2 || !hexpart(d->d_name, 2, &first))
            continue;
        char sub[4400];
        snprintf(sub, sizeof sub, "%s/%s", b->path, d->d_name);
        DIR *dd = opendir(sub);
        if (!dd)
            continue;
        for (struct dirent *e; (e = readdir(dd));) {
            size_t n = strlen(e->d_name);
            struct fk_fpr f = { 0 };
            if ((n != 38 && n != 62) || !hexpart(e->d_name, n, f.b + 1))
                continue;
            f.b[0] = first;
            f.len = (uint8_t)((n + 2) / 2);
            char path[4700];
            snprintf(path, sizeof path, "%s/%s", sub, e->d_name);
            struct stat st;
            size_t len;
            uint8_t *data;
            if (stat(path, &st) || !(data = read_file(path, &len)))
                continue;
            uint8_t tag[64];
            size_t taglen;
            certd_tag(&st, tag, &taglen);
            cb(ctx, &f, data, len, tag, taglen);
            free(data);
        }
        closedir(dd);
    }
    closedir(top);
    return true;
}

/* ----- the interface ----- */

bool fk_backend_lock(struct fk_backend *b, char *err, size_t errlen)
{
    if (b->kind == CERTD) {
        char lock[4200];
        snprintf(lock, sizeof lock, "%s/writelock", b->path);
        b->lock_fd = open(lock, O_RDWR | O_CREAT, 0644);
        if (b->lock_fd < 0 || flock(b->lock_fd, LOCK_EX)) {
            set_err(err, errlen, "cannot lock", lock);
            if (b->lock_fd >= 0)
                close(b->lock_fd);
            b->lock_fd = -1;
            return false;
        }
    } else if (b->kind == KEYBOX) {
        if (!kbx_lock(b, err, errlen))
            return false;
        if (!kbx_read(b, err, errlen)) {
            fk_backend_unlock(b);
            return false;
        }
    }
    return true;
}

void fk_backend_unlock(struct fk_backend *b)
{
    if (b->lock_fd >= 0) {
        flock(b->lock_fd, LOCK_UN);
        close(b->lock_fd);
        b->lock_fd = -1;
    }
    if (b->locked) {
        char lock[4200];
        snprintf(lock, sizeof lock, "%s.lock", b->path);
        unlink(lock);
        b->locked = false;
    }
    blobs_clear(b);
}

bool fk_backend_scan(struct fk_backend *b, fk_backend_cb cb, void *ctx)
{
    if (b->kind == CERTD)
        return certd_scan(b, cb, ctx);
    if (b->kind == KEYBOX)
        for (size_t i = 0; i < b->n; i++)
            if (b->blobs[i].data) {
                uint8_t tag[32];
                sha("SHA256", b->blobs[i].data, b->blobs[i].len, tag);
                cb(ctx, &b->blobs[i].fpr, b->blobs[i].data, b->blobs[i].len, tag, 32);
            }
    return true;
}

bool fk_backend_get(struct fk_backend *b, const struct fk_fpr *fpr, uint8_t **data, size_t *len)
{
    if (b->kind == CERTD) {
        char dir[4200], file[4300];
        certd_path(b, fpr, dir, sizeof dir, file, sizeof file);
        return (*data = read_file(file, len)) != NULL;
    }
    if (b->kind == KEYBOX)
        for (size_t i = 0; i < b->n; i++)
            if (b->blobs[i].data && b->blobs[i].fpr.len == fpr->len && !memcmp(b->blobs[i].fpr.b, fpr->b, fpr->len)) {
                if (!(*data = malloc(b->blobs[i].len ? b->blobs[i].len : 1)))
                    abort();
                memcpy(*data, b->blobs[i].data, b->blobs[i].len);
                *len = b->blobs[i].len;
                return true;
            }
    return false;
}

bool fk_backend_put(struct fk_backend *b, const struct fk_fpr *fpr, const uint8_t *data, size_t len,
                    uint8_t *tag, size_t *taglen)
{
    *taglen = 0;
    if (b->kind == SQLITE)
        return true;
    if (b->kind == CERTD) {
        char dir[4200], file[4300];
        certd_path(b, fpr, dir, sizeof dir, file, sizeof file);
        if (mkdir(dir, 0755) && errno != EEXIST)
            return false;
        struct stat st;
        if (!replace(b->path, file, data, len, "_foocks.tmp") || stat(file, &st))
            return false;
        certd_tag(&st, tag, taglen);
        return true;
    }
    /* keybox */
    if (fpr->len != 20)
        return false; /* version 1 blobs: v4 only */
    size_t flen;
    uint8_t *filtered = gpg_readable(data, len, &flen);
    if (!filtered)
        return false;
    data = filtered;
    len = flen;
    sha("SHA256", data, len, tag);
    *taglen = 32;
    for (size_t i = 0; i < b->n; i++)
        if (b->blobs[i].fpr.len == 20 && !memcmp(b->blobs[i].fpr.b, fpr->b, 20)) {
            if (b->blobs[i].len == len && !memcmp(b->blobs[i].data, data, len)) {
                free(filtered);
                return true;
            }
            free(b->blobs[i].data);
            b->blobs[i].data = filtered;
            b->blobs[i].len = len;
            b->dirty = true;
            return true;
        }
    struct blob x = { .fpr = *fpr, .data = filtered, .len = len };
    blobs_add(b, x);
    b->dirty = true;
    return true;
}

bool fk_backend_del(struct fk_backend *b, const struct fk_fpr *fpr)
{
    if (b->kind == CERTD) {
        char dir[4200], file[4300];
        certd_path(b, fpr, dir, sizeof dir, file, sizeof file);
        return !unlink(file) || errno == ENOENT;
    }
    if (b->kind == KEYBOX)
        for (size_t i = 0; i < b->n; i++)
            if (b->blobs[i].fpr.len == fpr->len && !memcmp(b->blobs[i].fpr.b, fpr->b, fpr->len)) {
                free(b->blobs[i].data);
                memmove(&b->blobs[i], &b->blobs[i + 1], (b->n - i - 1) * sizeof *b->blobs);
                b->n--;
                b->dirty = true;
                return true;
            }
    return true;
}

bool fk_backend_commit(struct fk_backend *b, char *err, size_t errlen)
{
    if (b->kind == KEYBOX && b->dirty) {
        if (!kbx_write(b, err, errlen))
            return false;
        b->dirty = false;
    }
    return true;
}
