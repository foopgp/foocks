/* foocksd - the key server (SPEC.md § 6, § 11, § 12.2).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * The network around hkp.c: libmicrohttpd, one thread for the requests,
 * the main thread for the cleaning runs and the signals; a mutex keeps
 * them apart on the store. Request rates limited per client address (IPv6
 * by /64), the peers exempt; X-Forwarded-For believed from the trusted
 * proxies only. Meant to run behind a TLS reverse proxy, under systemd.
 */
#include "conf.h"
#include "hkp.h"
#include "peers.h"
#include "template.h"
#include "util.h"

#include <curl/curl.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <microhttpd.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>


static const char *conf_dir = FK_CONF_DIR;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t stop, reload, catch_up = 1;

static struct fk_conf conf;
static struct fk_rules rules;
static struct fk_fprlist blocked;
static fsq_policy *policy;
static struct fk_server server;

/* ----- addresses ----- */

/* A client, as rate limits see it: an IPv4 address, or an IPv6 /64. */
struct who {
    uint8_t b[8];
    uint8_t v6;
};

static bool who_of(const char *text, struct who *w)
{
    struct in_addr a4;
    struct in6_addr a6;
    memset(w, 0, sizeof *w);
    if (inet_pton(AF_INET, text, &a4) == 1) {
        memcpy(w->b, &a4, 4);
        return true;
    }
    if (inet_pton(AF_INET6, text, &a6) == 1) {
        memcpy(w->b, &a6, 8);
        w->v6 = 1;
        return true;
    }
    return false;
}

static void who_of_sockaddr(const struct sockaddr *sa, struct who *w)
{
    memset(w, 0, sizeof *w);
    if (sa->sa_family == AF_INET) {
        memcpy(w->b, &((const struct sockaddr_in *)sa)->sin_addr, 4);
    } else if (sa->sa_family == AF_INET6) {
        const struct in6_addr *a = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a)) {
            memcpy(w->b, a->s6_addr + 12, 4);
        } else {
            memcpy(w->b, a->s6_addr, 8);
            w->v6 = 1;
        }
    }
}

static bool same(const struct who *a, const struct who *b)
{
    return a->v6 == b->v6 && !memcmp(a->b, b->b, sizeof a->b);
}

/* The peers' addresses: their names resolved at start and at each cleaning
 * run (a machine of a pool may move). */
static struct who *peers;
static size_t n_peers;

static void resolve_peers(void)
{
    struct who *list = NULL;
    size_t n = 0;
    for (size_t i = 0; i < conf.peer.n; i++) {
        const char *url = conf.peer.v[i];
        const char *host = strstr(url, "://") + 3;
        char name[256];
        size_t len = strcspn(host, ":");
        if (*host == '[') {
            host++;
            len = strcspn(host, "]");
        }
        snprintf(name, sizeof name, "%.*s", (int)len, host);
        struct addrinfo *res = NULL, hints = { .ai_socktype = SOCK_STREAM };
        if (getaddrinfo(name, NULL, &hints, &res))
            continue;
        for (struct addrinfo *r = res; r; r = r->ai_next) {
            if (!(list = realloc(list, (n + 1) * sizeof *list)))
                abort();
            who_of_sockaddr(r->ai_addr, &list[n++]);
        }
        freeaddrinfo(res);
    }
    free(peers);
    peers = list;
    n_peers = n;
}

static bool is_peer(const struct who *w)
{
    for (size_t i = 0; i < n_peers; i++)
        if (same(&peers[i], w))
            return true;
    return false;
}

static bool is_trusted_proxy(const struct who *w)
{
    for (size_t i = 0; i < conf.trusted_proxy.n; i++) {
        struct who p;
        if (who_of(conf.trusted_proxy.v[i], &p) && same(&p, w))
            return true;
    }
    return false;
}

/* ----- rate limits (§ 12.2) ----- */

#define SLOTS 8192

struct slot {
    struct who who;
    int64_t window; /* start of the window counted */
    unsigned get, post;
    bool used;
};

static struct slot slots[SLOTS];

/* Count a request of WHO; false when over the limit. A fixed window per
 * client: small, and enough against floods. */
static bool allowed(const struct who *w, bool post, int64_t now, int64_t *retry)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < sizeof w->b; i++)
        h = (h ^ w->b[i]) * 16777619u;
    h = (h ^ w->v6) * 16777619u;
    struct slot *s = NULL;
    for (size_t k = 0; k < 16; k++) {
        struct slot *c = &slots[(h + k) % SLOTS];
        if (c->used && same(&c->who, w)) {
            s = c;
            break;
        }
        if (!s && (!c->used || now - c->window >= conf.rate_window))
            s = c; /* a free or stale slot, unless the client is further on */
    }
    if (!s)
        return true; /* table full there: let it through rather than refuse */
    if (!s->used || !same(&s->who, w) || now - s->window >= conf.rate_window) {
        *s = (struct slot){ *w, now, 0, 0, true };
    }
    unsigned *n = post ? &s->post : &s->get;
    unsigned limit = post ? conf.rate_post : conf.rate_get;
    if (*n >= limit) {
        *retry = s->window + conf.rate_window - now;
        return false;
    }
    (*n)++;
    return true;
}

/* ----- static pages ----- */

/* The paths of HKP and of foocks' own operations; every other is a page. */
static bool is_op(const char *url)
{
    return !strncmp(url, "/pks/", 5) && url[5];
}

static const char *mime(const char *path)
{
    static const char *const types[][2] = {
        { ".html", "text/html; charset=utf-8" }, { ".js", "text/javascript; charset=utf-8" },
        { ".css", "text/css; charset=utf-8" },   { ".png", "image/png" },
        { ".jpg", "image/jpeg" },                { ".jpeg", "image/jpeg" },
        { ".svg", "image/svg+xml" },             { ".ico", "image/vnd.microsoft.icon" },
        { ".xml", "application/xml" },           { ".txt", "text/plain; charset=utf-8" },
        { ".asc", "application/pgp-keys" },
    };
    const char *dot = strrchr(path, '.');
    if (dot && !strchr(dot, '/'))
        for (size_t i = 0; i < sizeof types / sizeof *types; i++)
            if (!strcasecmp(dot, types[i][0]))
                return types[i][1];
    return "application/octet-stream";
}

static enum MHD_Result page_text(struct MHD_Connection *c, unsigned status, const char *text, const char *location)
{
    struct MHD_Response *r = MHD_create_response_from_buffer(strlen(text), (void *)text, MHD_RESPMEM_PERSISTENT);
    MHD_add_response_header(r, "Content-Type", "text/plain");
    MHD_add_response_header(r, "Server", "foocks");
    if (location)
        MHD_add_response_header(r, "Location", location);
    enum MHD_Result ret = MHD_queue_response(c, status, r);
    MHD_destroy_response(r);
    return ret;
}

/* URL from the directory HTML: a file, or a directory's index.html. No
 * component may start with a dot (no "..", no hidden file). */
static enum MHD_Result page(struct MHD_Connection *c, const char *html, const char *url, const char *method)
{
    if (strcmp(method, "GET") && strcmp(method, "HEAD"))
        return page_text(c, 405, "Method not allowed\n", NULL);
    if (*url != '/' || strstr(url, "/.") || strlen(html) + strlen(url) + 12 > 4096)
        return page_text(c, 404, "Not found\n", NULL);
    char path[4096];
    snprintf(path, sizeof path, "%s%s", html, url);
    struct stat st;
    if (!stat(path, &st) && S_ISDIR(st.st_mode)) {
        if (url[strlen(url) - 1] != '/') { /* relative links need the slash */
            char loc[4100];
            snprintf(loc, sizeof loc, "%s/", url);
            return page_text(c, 301, "Moved\n", loc);
        }
        strcat(path, "index.html");
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        if (fd >= 0)
            close(fd);
        return page_text(c, 404, "Not found\n", NULL);
    }
    struct MHD_Response *r = MHD_create_response_from_fd((uint64_t)st.st_size, fd);
    MHD_add_response_header(r, "Content-Type", mime(path));
    MHD_add_response_header(r, "Cache-Control", "max-age=3600");
    MHD_add_response_header(r, "Server", "foocks");
    enum MHD_Result ret = MHD_queue_response(c, MHD_HTTP_OK, r);
    MHD_destroy_response(r);
    return ret;
}

/* ----- requests ----- */

struct body {
    char *data;
    size_t len;
    bool too_large;
};

struct args {
    struct fk_arg *v;
    size_t n;
};

static enum MHD_Result collect_arg(void *cls, enum MHD_ValueKind kind, const char *key, const char *value)
{
    struct args *a = cls;
    (void)kind;
    if (!(a->v = realloc(a->v, (a->n + 1) * sizeof *a->v)))
        abort();
    a->v[a->n++] = (struct fk_arg){ key, value ? value : "" };
    return MHD_YES;
}

/* The client: the connection's address, or what a trusted proxy says. */
static void client(struct MHD_Connection *c, struct who *w)
{
    const union MHD_ConnectionInfo *ci = MHD_get_connection_info(c, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
    memset(w, 0, sizeof *w);
    if (ci && ci->client_addr)
        who_of_sockaddr(ci->client_addr, w);
    const char *xff = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "X-Forwarded-For");
    if (xff && is_trusted_proxy(w)) {
        /* The last address is the one our proxy added. */
        const char *last = strrchr(xff, ',');
        char addr[64];
        snprintf(addr, sizeof addr, "%s", last ? last + 1 : xff);
        char *a = addr;
        while (*a == ' ')
            a++;
        a[strcspn(a, " ")] = 0;
        struct who fw;
        if (who_of(a, &fw))
            *w = fw;
    }
}

static enum MHD_Result reply(struct MHD_Connection *c, struct fk_response *rs, int64_t retry)
{
    struct MHD_Response *r =
        MHD_create_response_from_buffer_with_free_callback(rs->len, rs->body, &free);
    rs->body = NULL;
    MHD_add_response_header(r, "Content-Type", rs->content_type ? rs->content_type : "text/plain");
    MHD_add_response_header(r, "Access-Control-Allow-Origin", "*");
    MHD_add_response_header(r, "Server", "foocks");
    if (rs->multi_search)
        MHD_add_response_header(r, "X-HKP-Multi-Search", "100");
    if (rs->last_modified > 0) {
        /* RFC 9110 § 5.6.7, in English whatever the locale. */
        static const char *const day[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
        static const char *const mon[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
        time_t t = (time_t)rs->last_modified;
        struct tm tm;
        char s[40];
        if (gmtime_r(&t, &tm)) {
            snprintf(s, sizeof s, "%s, %02d %s %04d %02d:%02d:%02d GMT", day[tm.tm_wday], tm.tm_mday,
                     mon[tm.tm_mon], tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
            MHD_add_response_header(r, "Last-Modified", s);
        }
    }
    if (retry > 0) {
        char s[32];
        snprintf(s, sizeof s, "%lld", (long long)retry);
        MHD_add_response_header(r, "Retry-After", s);
    }
    enum MHD_Result ret = MHD_queue_response(c, (unsigned)rs->status, r);
    MHD_destroy_response(r);
    return ret;
}

static enum MHD_Result handle(void *cls, struct MHD_Connection *c, const char *url, const char *method,
                              const char *version, const char *upload, size_t *upload_size, void **state)
{
    (void)cls, (void)version;
    struct body *b = *state;
    if (!b) { /* the headers: nothing yet */
        if (!(b = calloc(1, sizeof *b)))
            abort();
        *state = b;
        return MHD_YES;
    }
    if (*upload_size) { /* a piece of the body */
        if (b->len + *upload_size > conf.max_submission) {
            b->too_large = true;
        } else {
            if (!(b->data = realloc(b->data, b->len + *upload_size + 1)))
                abort();
            memcpy(b->data + b->len, upload, *upload_size);
            b->len += *upload_size;
        }
        *upload_size = 0;
        return MHD_YES;
    }

    int64_t now = time(NULL), retry = 0;
    struct fk_response rs = { 0 };
    struct who w;
    bool post = !strcmp(method, "POST");
    enum MHD_Result ret;
    pthread_mutex_lock(&lock);
    client(c, &w); /* reads the trusted proxies, which a reload replaces */
    if (b->too_large) {
        rs.status = 413;
        rs.body = strdup("Submission too large\n");
        rs.len = strlen(rs.body);
        rs.content_type = "text/plain";
    } else if (!is_peer(&w) && !allowed(&w, post, now, &retry)) {
        rs.status = 429;
        rs.body = strdup("Too many requests\n");
        rs.len = strlen(rs.body);
        rs.content_type = "text/plain";
    } else if (!is_op(url)) {
        /* A page: read from the disk without the store's lock. */
        char html[4096];
        snprintf(html, sizeof html, "%s", conf.html); /* a reload replaces conf */
        pthread_mutex_unlock(&lock);
        return *html ? page(c, html, url, method) : page_text(c, 404, "Not found\n", NULL);
    } else {
        struct args a = { NULL, 0 };
        MHD_get_connection_values(c, MHD_GET_ARGUMENT_KIND, collect_arg, &a);
        struct fk_request rq = { method, url, a.v, a.n, b->data ? b->data : "", b->len };
        fk_hkp_handle(&server, &rq, now, &rs);
        free(a.v);
    }
    pthread_mutex_unlock(&lock);
    ret = reply(c, &rs, retry);
    fk_response_free(&rs);
    return ret;
}

static void done(void *cls, struct MHD_Connection *c, void **state, enum MHD_RequestTerminationCode code)
{
    (void)cls, (void)c, (void)code;
    struct body *b = *state;
    if (b) {
        free(b->data);
        free(b);
    }
    *state = NULL;
}

/* ----- configuration ----- */

static char *index_template;

static bool load(void)
{
    char err[1024];
    struct fk_conf c;
    struct fk_fprlist bl;
    fk_conf_init(&c);
    if (!fk_conf_load_dir(&c, conf_dir, err, sizeof err) || !fk_conf_blocklist(&c, &bl, err, sizeof err)) {
        fprintf(stderr, "%sfoocksd: Error: %s\n", fk_prio(FK_ERR), err);
        fk_conf_free(&c);
        return false;
    }
    if (conf.store && strcmp(conf.store, c.store))
        fprintf(stderr, "%sfoocksd: Warning: store changed: restart to use it\n", fk_prio(FK_WARNING));
    fk_conf_free(&conf);
    free(blocked.v);
    conf = c;
    blocked = bl;
    fk_conf_rules(&conf, &rules);
    rules.blocked = blocked.v;
    rules.n_blocked = blocked.n;
    fsq_policy_free(policy);
    policy = fsq_policy_new(conf.accept_sha1);
    /* The template, read once here rather than at each request. */
    free(index_template);
    index_template = NULL;
    if (*conf.templates) {
        char path[4200];
        snprintf(path, sizeof path, "%s/key_index.html", conf.templates);
        if (!(index_template = tmpl_load_file(path)))
            fprintf(stderr, "%sfoocksd: Warning: %s unreadable: op=index answers plain text\n",
                    fk_prio(FK_WARNING), path);
    }
    server.index_template = index_template;
    server.conf = &conf;
    server.rules = &rules;
    server.policy = policy;
    if (server.store)
        fk_store_set_log_level(server.store, conf.log_level);
    resolve_peers();
    return true;
}

static void on_signal(int sig)
{
    if (sig == SIGHUP)
        reload = 1;
    else
        stop = 1;
}

static void cleaning_run(void)
{
    pthread_mutex_lock(&lock);
    int64_t now = time(NULL);
    long synced = fk_store_sync(server.store, &rules, policy, now, NULL, NULL);
    long deleted = synced < 0 ? -1 : fk_store_clean(server.store, &rules, policy, now, NULL, NULL);
    resolve_peers();
    pthread_mutex_unlock(&lock);
    if (synced < 0 || deleted < 0)
        fprintf(stderr, "%sfoocksd: Error: the cleaning run failed\n", fk_prio(FK_ERR));
}

/* Propagation (§ 9.2): the outbox delivered every 2 seconds; the peers
 * caught up with at start and at each reload. */
static void *propagation(void *arg)
{
    (void)arg;
    while (!stop) {
        if (catch_up) {
            catch_up = 0;
            fk_peers_catch_up(&server, &lock);
        }
        fk_peers_deliver(&server, &lock);
        for (int i = 0; i < 20 && !stop && !catch_up; i++) {
            struct timespec ts = { 0, 100 * 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
    }
    return NULL;
}

static void help(void)
{
    printf("Usage: foocksd [OPTIONS]\n"
           "The foocks key server: HKP, /pks/conf, /pks/stats, /pks/log and the\n"
           "static pages, on the addresses of the listen directive, behind a TLS\n"
           "reverse proxy for https. SIGHUP\n"
           "reloads the configuration, SIGTERM stops.\n"
           "\n"
           "The reverse proxy: an example site for Apache and one for nginx, each\n"
           "with its steps in its comments.\n"
           "  %s/apache2/foocks.conf\n"
           "      copied into /etc/apache2/sites-available/, then a2ensite foocks\n"
           "  %s/nginx/foocks\n"
           "      copied into /etc/nginx/sites-available/, linked from sites-enabled/\n"
           "\n"
           "OPTIONS:\n"
           "  -c, --conf DIR    Configuration directory - Default: %s\n"
           "  -h, --help        Print this help\n"
           "  -V, --version     Print the version\n",
           FOOCKS_EXAMPLES, FOOCKS_EXAMPLES, FK_CONF_DIR);
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--conf")) && i + 1 < argc) {
            conf_dir = argv[++i];
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            help();
            return 0;
        } else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            printf("foocksd %s\n", FOOCKS_VERSION);
            return 0;
        } else {
            fprintf(stderr, "%sfoocksd: Error: Unrecognized option '%s'.\nTry 'foocksd --help'.\n",
                    fk_prio(FK_ERR), argv[i]);
            return 2;
        }
    }
    if (!load())
        return 1;
    char err[1024];
    if (!(server.store = fk_store_open(conf.store, err, sizeof err))) {
        fprintf(stderr, "%sfoocksd: Error: %s\n", fk_prio(FK_ERR), err);
        return 1;
    }
    fk_store_set_log_level(server.store, conf.log_level);
    if (!conf.listen.n) {
        fprintf(stderr, "%sfoocksd: Error: listen: no address\n", fk_prio(FK_ERR));
        return 1;
    }
    cleaning_run(); /* sync with the backend, and clean, before serving */

    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    /* One daemon per listen address, each its own thread; the requests
     * still go one at a time, through the lock. The addresses are those
     * of the start: a reload does not change them. */
    size_t nd = conf.listen.n;
    struct MHD_Daemon **d = calloc(nd, sizeof *d);
    if (!d)
        abort();
    for (size_t i = 0; i < nd; i++) {
        struct sockaddr_storage ss;
        socklen_t sslen;
        fk_listen_parse(conf.listen.v[i], &ss, &sslen); /* checked when read */
        bool any = !strncmp(conf.listen.v[i], "*:", 2);
        unsigned flags = MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_ERROR_LOG
                         | (any ? MHD_USE_DUAL_STACK : ss.ss_family == AF_INET6 ? MHD_USE_IPv6 : 0);
        d[i] = MHD_start_daemon(flags, 0, NULL, NULL, handle, NULL, MHD_OPTION_SOCK_ADDR, (struct sockaddr *)&ss,
                                MHD_OPTION_NOTIFY_COMPLETED, done, NULL, MHD_OPTION_CONNECTION_TIMEOUT, 30u,
                                MHD_OPTION_END);
        if (!d[i]) {
            fprintf(stderr, "%sfoocksd: Error: cannot listen on %s\n", fk_prio(FK_ERR), conf.listen.v[i]);
            return 1;
        }
        fprintf(stderr, "%sfoocksd: listening on %s\n", fk_prio(FK_NOTICE), conf.listen.v[i]);
    }
    curl_global_init(CURL_GLOBAL_DEFAULT);
    pthread_t prop;
    pthread_create(&prop, NULL, propagation, NULL);

    int64_t next = time(NULL) + conf.clean_period;
    while (!stop) {
        sleep(1);
        if (reload) {
            reload = 0;
            pthread_mutex_lock(&lock);
            bool ok = load();
            pthread_mutex_unlock(&lock);
            fprintf(stderr, "%sfoocksd: configuration %s\n", fk_prio(ok ? FK_NOTICE : FK_WARNING),
                    ok ? "reloaded" : "kept: the new one has an error");
            next = time(NULL);
            catch_up = 1;
        }
        if (time(NULL) >= next) {
            cleaning_run();
            next = time(NULL) + conf.clean_period;
        }
    }
    for (size_t i = 0; i < nd; i++)
        MHD_stop_daemon(d[i]);
    free(d);
    pthread_join(prop, NULL);
    curl_global_cleanup();
    fk_store_close(server.store);
    fsq_policy_free(policy);
    free(blocked.v);
    free(peers);
    fk_conf_free(&conf);
    free(index_template);
    fprintf(stderr, "%sfoocksd: stopped\n", fk_prio(FK_NOTICE));
    return 0;
}
