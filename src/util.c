/* util.c - small things the command, the server and the store share.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "util.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* Days from 1970-01-01 to Y-M-D (proleptic Gregorian). */
static int64_t days_from_civil(int64_t y, int m, int d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

bool fk_parse_date(const char *s, bool end_of_day, int64_t *out)
{
    int y, mo, d, h = 0, mi = 0, se = 0, n = 0;
    if (!strcmp(s, "now")) {
        *out = time(NULL);
        return true;
    }
    if (sscanf(s, "%4d-%2d-%2d%n", &y, &mo, &d, &n) != 3)
        return false;
    bool day = true;
    if (s[n] == 'T') {
        int k = 0;
        if (sscanf(s + n, "T%2d:%2d:%2dZ%n", &h, &mi, &se, &k) != 3 || !k || s[n + k])
            return false;
        day = false;
    } else if (s[n]) {
        return false;
    }
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60)
        return false;
    *out = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se + (day && end_of_day ? 86399 : 0);
    return true;
}

void fk_iso_time(int64_t t, char out[32])
{
    time_t tt = (time_t)t;
    struct tm tm;
    gmtime_r(&tt, &tm);
    strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

void fk_json_string(FILE *out, const char *s)
{
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\')
            fprintf(out, "\\%c", *p);
        else if (*p == '\n')
            fputs("\\n", out);
        else if (*p < 0x20)
            fprintf(out, "\\u%04x", *p);
        else
            fputc(*p, out);
    }
    fputc('"', out);
}

void fk_hex(FILE *out, const uint8_t *b, size_t len)
{
    for (size_t i = 0; i < len; i++)
        fprintf(out, "%02X", b[i]);
}

size_t fk_url_decode(char *s)
{
    char *o = s;
    for (const char *p = s; *p; p++) {
        if (*p == '+') {
            *o++ = ' ';
        } else if (*p == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
            char hx[3] = { p[1], p[2], 0 };
            *o++ = (char)strtol(hx, NULL, 16);
            p += 2;
        } else {
            *o++ = *p;
        }
    }
    *o = 0;
    return (size_t)(o - s);
}

static const char *const levels[] = { "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug" };

int fk_level_parse(const char *s)
{
    if (s[0] >= '0' && s[0] <= '7' && !s[1])
        return s[0] - '0';
    if (!strcasecmp(s, "error"))
        return FK_ERR;
    if (!strcasecmp(s, "warn"))
        return FK_WARNING;
    for (int i = FK_EMERG; i <= FK_DEBUG; i++)
        if (!strcasecmp(s, levels[i]))
            return i;
    return -1;
}

const char *fk_level_name(int level)
{
    return level >= FK_EMERG && level <= FK_DEBUG ? levels[level] : "?";
}

const char *fk_prio(int level)
{
    static const char *const prio[] = { "<0>", "<1>", "<2>", "<3>", "<4>", "<5>", "<6>", "<7>" };
    static int journal = -1;
    if (journal < 0)
        journal = getenv("JOURNAL_STREAM") != NULL;
    return journal && level >= FK_EMERG && level <= FK_DEBUG ? prio[level] : "";
}
