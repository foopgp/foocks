/* util.h - small things the command, the server and the store share.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef FOOCKS_UTIL_H
#define FOOCKS_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* "now", YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC), into seconds since the
 * epoch. With END_OF_DAY, a bare date means its last second. */
bool fk_parse_date(const char *s, bool end_of_day, int64_t *out);

/* T as YYYY-MM-DDTHH:MM:SSZ. */
void fk_iso_time(int64_t t, char out[32]);

/* S as a JSON string, quotes included. */
void fk_json_string(FILE *out, const char *s);

/* Bytes in capital hexadecimal. */
void fk_hex(FILE *out, const uint8_t *b, size_t len);

/* Decode a form or query value in place: '+' is a space, %XX a byte.
 * Returns the new length. */
size_t fk_url_decode(char *s);

/* The levels of the journal (SPEC § 10), syslog's: 0 emerg, 1 alert,
 * 2 crit, 3 err, 4 warning, 5 notice, 6 info, 7 debug. The lower, the more
 * serious. */
enum { FK_EMERG, FK_ALERT, FK_CRIT, FK_ERR, FK_WARNING, FK_NOTICE, FK_INFO, FK_DEBUG };

/* A level by its name (error and warn too, any case) or its digit; -1 if
 * it is neither. */
int fk_level_parse(const char *s);
const char *fk_level_name(int level);

/* "<N>" to begin a line to stderr at LEVEL when stderr is the systemd
 * journal (sd-daemon(3)): journalctl -p sorts it then. "" otherwise. */
const char *fk_prio(int level);

#endif /* FOOCKS_UTIL_H */
