/* On-console loopback HTTP Range proxy for direct PS4 PKG streaming installs.
 *
 * Sony's BGFT HTTP installer (sceBgftServiceIntDownloadRegisterTask) writes
 * directly into its task file and moves it into /user/app/<TITLE_ID>/app.pkg
 * on completion, needing ~1x space instead of 2x. However, BGFT's own HTTP
 * stack cannot reliably talk to modern HTTPS/TLS hosts (such as Cloudflare R2
 * presigned URLs), custom referers or signed query strings.
 *
 * This module binds a lightweight multi-threaded TCP listener strictly to
 * 127.0.0.1:0 (never exposed to the LAN) and serves Range requests for
 * registered PKG streams by piping upstream bytes straight from libcurl to
 * BGFT in 16 MiB slices, reusing the upstream TLS handle and holding only a
 * small constant memory buffer per connection. */
#include "pkg_stream.h"
#include "archive_account.h"
#include "https.h"
#include "links.h"
#include "network.h"
#include "provider_network.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define PKG_STREAM_SLOTS 4
#define PKG_STREAM_MAX_CONNS 6
#define PKG_STREAM_SLICE_BYTES (16ULL * 1024ULL * 1024ULL)
#define PKG_STREAM_MAX_SEGMENTS 8U
#define PKG_STREAM_CHUNK_BYTES (2ULL * 1024ULL * 1024ULL)
#define PKG_STREAM_MAX_REQ 8192
#define PKG_STREAM_IDLE_SECS 30
#define PKG_STREAM_MAX_KEEPALIVE 128

typedef struct {
    bool used;
    char token[65];
    char url[sizeof ((Release *)0)->url];
    char fallback_url[sizeof ((Release *)0)->url];
    char source[16];
    int64_t size;
    unsigned max_connections;
    unsigned char header[PKG_STREAM_HEADER_BYTES];
    size_t header_len;
    atomic_bool cancelled;
    atomic_uint active_conns;
    atomic_uint active_segments;
    atomic_uint active_chunk_mib;
    atomic_uint active_ring_slots;
    atomic_uint rate_limit_hits;
    atomic_long rate_limit_status;
    atomic_uint_fast64_t bytes_sent;
    atomic_uint_fast64_t bytes_received;
    atomic_long last_http_status;
    atomic_int last_curl_code;
} StreamSlot;

static pthread_mutex_t stream_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t stream_cond = PTHREAD_COND_INITIALIZER;
static StreamSlot slots[PKG_STREAM_SLOTS];
static int listen_fd = -1;
static int listen_port = 0;
static bool server_started = false;
static atomic_bool server_stopping;
static atomic_uint conn_count;
static pthread_t accept_thread;

static bool host_is_or_under(const char *host, const char *domain) {
    size_t hn = strlen(host), dn = strlen(domain);
    return (hn == dn && !strcasecmp(host, domain)) ||
           (hn > dn + 1 && host[hn - dn - 1] == '.' && !strcasecmp(host + hn - dn, domain));
}

static bool akirabox_url(const char *url) {
    if (!url || !*url) return false;
    CURLU *parsed = curl_url();
    char *host = NULL;
    bool match = parsed && !curl_url_set(parsed, CURLUPART_URL, url, 0) &&
                 !curl_url_get(parsed, CURLUPART_HOST, &host, 0) && host &&
                 (host_is_or_under(host, "akirabox.com") ||
                  host_is_or_under(host, "akirabox.to") ||
                  host_is_or_under(host, "akirabox.xyz"));
    curl_free(host);
    curl_url_cleanup(parsed);
    return match;
}

static bool onefichier_url(const char *url) {
    if (!url || !*url) return false;
    CURLU *parsed = curl_url();
    char *host = NULL;
    bool match = parsed && !curl_url_set(parsed, CURLUPART_URL, url, 0) &&
                 !curl_url_get(parsed, CURLUPART_HOST, &host, 0) && host &&
                 host_is_or_under(host, "1fichier.com");
    curl_free(host);
    curl_url_cleanup(parsed);
    return match;
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t stream_416_cooldown_ms(void) {
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_416_COOLDOWN_MS");
    if (env && *env) {
        char *end = NULL;
        unsigned long long v = strtoull(env, &end, 10);
        if (end != env && !*end && v >= 50ULL && v <= 15000ULL)
            return (uint64_t)v;
    }
#endif
    return 6000ULL;
}

static uint64_t stream_aimd_interval_ms(void) {
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_AIMD_INTERVAL_MS");
    if (env && *env) {
        char *end = NULL;
        unsigned long long v = strtoull(env, &end, 10);
        if (end != env && !*end && v >= 50ULL && v <= 30000ULL)
            return (uint64_t)v;
    }
#endif
    return 30000ULL;
}

static unsigned stream_aimd_chunks(void) {
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_AIMD_CHUNKS");
    if (env && *env) {
        char *end = NULL;
        unsigned long long v = strtoull(env, &end, 10);
        if (end != env && !*end && v >= 1ULL && v <= 64ULL)
            return (unsigned)v;
    }
#endif
    return 12U;
}

static uint64_t stream_large_chunk_bytes(void) {
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_GROW_CHUNK_BYTES");
    if (env && *env) {
        char *end = NULL;
        unsigned long long v = strtoull(env, &end, 10);
        if (end != env && !*end && v >= 32768ULL && v <= 16ULL * 1024ULL * 1024ULL)
            return (uint64_t)v;
    }
    return 0;
#else
    return 16ULL * 1024ULL * 1024ULL;
#endif
}

static uint64_t stream_launch_gap_base_ms(void) {
#ifdef ORBIT_TEST
    return 50ULL;
#else
    return 3000ULL;
#endif
}

static unsigned chunk_bytes_to_mib(uint64_t bytes) {
    if (!bytes) return 0;
    return (unsigned)((bytes + 1048575ULL) / 1048576ULL);
}

static unsigned char *alloc_ring_arena(unsigned *io_slots, uint64_t *io_chunk) {
    unsigned slots_n = *io_slots;
    uint64_t req_chunk = *io_chunk;
    static const uint64_t fallback_chunks[] = {
        12ULL * 1024ULL * 1024ULL,
        8ULL * 1024ULL * 1024ULL,
        4ULL * 1024ULL * 1024ULL,
        PKG_STREAM_CHUNK_BYTES,
    };
    while (slots_n >= 2U) {
        unsigned char *p = malloc((size_t)slots_n * (size_t)req_chunk);
        if (p) {
            *io_slots = slots_n;
            *io_chunk = req_chunk;
            return p;
        }
        for (size_t i = 0; i < sizeof fallback_chunks / sizeof fallback_chunks[0]; i++) {
            if (fallback_chunks[i] < req_chunk) {
                p = malloc((size_t)slots_n * (size_t)fallback_chunks[i]);
                if (p) {
                    *io_slots = slots_n;
                    *io_chunk = fallback_chunks[i];
                    return p;
                }
            }
        }
        slots_n /= 2U;
    }
    return NULL;
}

static bool content_id_ok(const char *s) {
    size_t n = strlen(s);
    if (n < 21 || n > 36 ||
        strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != n)
        return false;
    return s[6] == '-' && s[16] == '_' && s[19] == '-';
}

static bool strong_etag(const char *value) {
    size_t length = strlen(value);
    if (length < 2 || value[0] != '"' || value[length - 1] != '"') return false;
    for (size_t i = 1; i + 1 < length; i++)
        if ((unsigned char)value[i] < 33 || value[i] == '"' || (unsigned char)value[i] == 127)
            return false;
    return true;
}

static void trim_header_value(char *out, size_t cap, const char *s, size_t n) {
    while (n && (*s == ' ' || *s == '\t')) {
        s++;
        n--;
    }
    while (n && (s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == ' ' || s[n - 1] == '\t'))
        n--;
    if (n >= cap) n = cap - 1;
    memcpy(out, s, n);
    out[n] = 0;
}

#ifndef ORBIT_DESKTOP
static int tune_curl_socket(void *arg, curl_socket_t fd, curlsocktype purpose) {
    (void)arg;
    (void)purpose;
    int original = 0;
    socklen_t length = sizeof original;
    if (!getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &original, &length) && original < 1024 * 1024) {
        int desired = 1024 * 1024;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &desired, sizeof desired);
    }
    return CURL_SOCKOPT_OK;
}
#endif

static void configure_upstream_base(CURL *c, const char *url, const char *source) {
    https_use_orbit_ca(c);
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_PROXY, "");
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(c, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_LIMIT, 1024L);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_TIME, 45L);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "OrbitStore/" ORBIT_VERSION);
    curl_easy_setopt(c, CURLOPT_OPENSOCKETFUNCTION, provider_open_socket);
#ifdef ORBIT_TEST
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http");
    curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "http");
#else
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https,http");
    curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "https,http");
#endif
    if (source && !strcmp(source, "archive"))
        archive_account_apply(c);
    if ((source && !strcmp(source, "akirabox")) || akirabox_url(url))
        curl_easy_setopt(c, CURLOPT_REFERER, "https://akirabox.to/");
#ifndef ORBIT_DESKTOP
    curl_easy_setopt(c, CURLOPT_SOCKOPTFUNCTION, tune_curl_socket);
    curl_easy_setopt(c, CURLOPT_SOCKOPTDATA, NULL);
#endif
}

/* ---- upstream PKG header probe ---- */

typedef struct {
    CURL *handle;
    atomic_bool *cancel;
    long status;
    int64_t cr_start, cr_end, cr_total, content_length;
    bool have_cr, bad_url;
    char etag[256], modified[128], disposition[512], content_type[128];
    unsigned char bytes[PKG_STREAM_HEADER_BYTES];
    size_t used;
    bool overflow;
} ProbeCtx;

static int probe_prereq(void *arg, char *remote, char *local, int rport, int lport) {
    (void)remote;
    (void)local;
    (void)rport;
    (void)lport;
    ProbeCtx *ctx = arg;
    if (atomic_load(&orbit.stop) || (ctx->cancel && atomic_load(ctx->cancel)))
        return CURL_PREREQFUNC_ABORT;
    char *url = NULL;
    curl_easy_getinfo(ctx->handle, CURLINFO_EFFECTIVE_URL, &url);
    if (!link_stream_url_allowed(url)) {
        ctx->bad_url = true;
        return CURL_PREREQFUNC_ABORT;
    }
    return CURL_PREREQFUNC_OK;
}

static int probe_progress(void *arg, curl_off_t dt, curl_off_t dn, curl_off_t ut, curl_off_t un) {
    (void)dt;
    (void)dn;
    (void)ut;
    (void)un;
    ProbeCtx *ctx = arg;
    return (atomic_load(&orbit.stop) || (ctx->cancel && atomic_load(ctx->cancel))) ? 1 : 0;
}

static size_t probe_headers(char *data, size_t size, size_t count, void *opaque) {
    ProbeCtx *ctx = opaque;
    size_t n = size * count;
    if (n >= 5 && !strncmp(data, "HTTP/", 5)) {
        /* Reset per-response metadata on redirects. */
        ctx->status = 0;
        ctx->have_cr = false;
        ctx->cr_start = ctx->cr_end = ctx->cr_total = 0;
        ctx->content_length = -1;
        ctx->etag[0] = ctx->modified[0] = ctx->disposition[0] = ctx->content_type[0] = 0;
        ctx->used = 0;
        const char *sp = memchr(data, ' ', n);
        if (sp) ctx->status = strtol(sp + 1, NULL, 10);
        return n;
    }
    const char *colon = memchr(data, ':', n);
    if (!colon) return n;
    size_t klen = (size_t)(colon - data);
    const char *val = colon + 1;
    size_t vlen = n - klen - 1;
    char buf[512];
    trim_header_value(buf, sizeof buf, val, vlen);
    if (klen == 13 && !strncasecmp(data, "Content-Range", 13)) {
        unsigned long long s = 0, e = 0, t = 0;
        if (!strncasecmp(buf, "bytes ", 6) &&
            sscanf(buf + 6, "%llu-%llu/%llu", &s, &e, &t) == 3 && e >= s && t > e) {
            ctx->have_cr = true;
            ctx->cr_start = (int64_t)s;
            ctx->cr_end = (int64_t)e;
            ctx->cr_total = (int64_t)t;
        }
    } else if (klen == 14 && !strncasecmp(data, "Content-Length", 14)) {
        char *end = NULL;
        long long v = strtoll(buf, &end, 10);
        if (end != buf && !*end && v >= 0) ctx->content_length = (int64_t)v;
    } else if (klen == 4 && !strncasecmp(data, "ETag", 4)) {
        copy_text(ctx->etag, sizeof ctx->etag, buf);
    } else if (klen == 13 && !strncasecmp(data, "Last-Modified", 13)) {
        copy_text(ctx->modified, sizeof ctx->modified, buf);
    } else if (klen == 19 && !strncasecmp(data, "Content-Disposition", 19)) {
        copy_text(ctx->disposition, sizeof ctx->disposition, buf);
    } else if (klen == 12 && !strncasecmp(data, "Content-Type", 12)) {
        copy_text(ctx->content_type, sizeof ctx->content_type, buf);
        for (char *p = ctx->content_type; *p; p++)
            *p = (char)tolower((unsigned char)*p);
    }
    return n;
}

static size_t probe_body(char *data, size_t size, size_t count, void *opaque) {
    ProbeCtx *ctx = opaque;
    size_t n = size * count;
    if (atomic_load(&orbit.stop) || (ctx->cancel && atomic_load(ctx->cancel))) return 0;
    if (ctx->status != 206) {
        /* Stop immediately on 200 (server ignored Range) or error bodies. */
        return 0;
    }
    if (n > sizeof ctx->bytes - ctx->used) {
        ctx->overflow = true;
        return 0;
    }
    memcpy(ctx->bytes + ctx->used, data, n);
    ctx->used += n;
    return n;
}

int pkg_stream_probe(const char *url, const char *source, atomic_bool *cancel,
                     PkgStreamMeta *out, char *error, size_t cap) {
    memset(out, 0, sizeof *out);
    if (!link_stream_url_allowed(url)) {
        copy_text(error, cap, "Paste a direct HTTP or HTTPS link to a PS4 PKG file.");
        return -1;
    }
    CURL *c = curl_easy_init();
    if (!c) {
        copy_text(error, cap, "Could not start the link check.");
        return -1;
    }
    ProbeCtx ctx = {.handle = c, .cancel = cancel, .content_length = -1};
    configure_upstream_base(c, url, source);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(c, CURLOPT_RANGE, "0-1087");
    curl_easy_setopt(c, CURLOPT_PREREQFUNCTION, probe_prereq);
    curl_easy_setopt(c, CURLOPT_PREREQDATA, &ctx);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, probe_headers);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, &ctx);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, probe_body);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &ctx);
    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, probe_progress);
    curl_easy_setopt(c, CURLOPT_XFERINFODATA, &ctx);
    CURLcode rc = curl_easy_perform(c);
    char *final = NULL;
    if (curl_easy_getinfo(c, CURLINFO_EFFECTIVE_URL, &final) == CURLE_OK && final &&
        strlen(final) < sizeof out->final_url)
        copy_text(out->final_url, sizeof out->final_url, final);
    curl_easy_cleanup(c);
    out->http_status = ctx.status;

    if (ctx.bad_url) {
        copy_text(error, cap, "Provider returned an unsupported download address.");
        return -1;
    }
    if (atomic_load(&orbit.stop) || (cancel && atomic_load(cancel))) {
        copy_text(error, cap, "Orbit is stopping. Nothing was added to Downloads.");
        return -1;
    }
    if (!ctx.status) {
        snprintf(error, cap, "Orbit couldn't reach this link (%s).", curl_easy_strerror(rc));
        return -1;
    }
    if (ctx.status == 401 || ctx.status == 403 || ctx.status == 404 || ctx.status == 410) {
        copy_text(error, cap,
                  "The server refused this link. Check that it's a direct download link that hasn't expired.");
        return -1;
    }
    if (ctx.status == 429 || ctx.status >= 500) {
        copy_text(error, cap, "The server is busy. Try again shortly.");
        return -1;
    }
    if (strstr(ctx.content_type, "text/") || strstr(ctx.content_type, "json") ||
        strstr(ctx.content_type, "xml")) {
        copy_text(error, cap,
                  "This link opens a web page, not a file. Copy the file's direct download link instead.");
        return -1;
    }
    if (ctx.status == 200) {
        out->unsupported_range = true;
        copy_text(error, cap,
                  "This server doesn't support byte ranges for direct install. Download the file normally instead.");
        return -1;
    }
    if (ctx.status == 416) {
        out->unsupported_range = true;
        copy_text(error, cap, "This link does not point to a valid PS4 PKG file.");
        return -1;
    }
    if (ctx.status != 206 || rc != CURLE_OK || ctx.overflow || !ctx.have_cr || ctx.cr_start != 0 ||
        ctx.cr_end != PKG_STREAM_HEADER_BYTES - 1 || ctx.used != PKG_STREAM_HEADER_BYTES) {
        snprintf(error, cap, "The server answered HTTP %ld instead of a file.", ctx.status);
        return -1;
    }
    if (ctx.cr_total < PKG_STREAM_HEADER_BYTES || ctx.cr_total > 9007199254740991LL) {
        copy_text(error, cap, "The server didn't say how big the file is, so Orbit can't download it.");
        return -1;
    }

    bool ps5 = !memcmp(ctx.bytes, "\x7f" "FIH", 4);
    bool cnt = !memcmp(ctx.bytes, "\x7f" "CNT", 4);
    if (ps5) {
        copy_text(error, cap, "This is a PS5 package; it can't be installed on PS4.");
        return -1;
    }
    if (!cnt) {
        copy_text(error, cap, "This link does not point to a valid PS4 PKG file.");
        return -1;
    }
    char cid[37];
    memcpy(cid, ctx.bytes + 0x40, 36);
    cid[36] = 0;
    if (!content_id_ok(cid)) {
        copy_text(error, cap, "This link does not point to a valid PS4 PKG file.");
        return -1;
    }
    if (!strncmp(cid + 7, "PPSA", 4)) {
        copy_text(error, cap, "This is a PS5 package; it can't be installed on PS4.");
        return -1;
    }
    uint64_t declared = 0;
    for (int i = 0; i < 8; i++) declared = (declared << 8) | ctx.bytes[0x430 + i];
    if (declared && declared != (uint64_t)ctx.cr_total) {
        copy_text(error, cap, "This link does not point to a valid PS4 PKG file.");
        return -1;
    }
    uint32_t content_type = 0, flags = 0;
    for (int i = 0; i < 4; i++) {
        content_type = (content_type << 8) | ctx.bytes[0x74 + i];
        flags = (flags << 8) | ctx.bytes[0x78 + i];
    }
    const char *pkg_type = content_type == 0x1A   ? "PS4GD"
                           : content_type == 0x1B ? "PS4AC"
                           : content_type == 0x1C ? "PS4AL"
                           : content_type == 0x1E ? "PS4DP"
                                                  : NULL;
    if (!pkg_type) {
        copy_text(error, cap, "This package type cannot be streamed directly. Download it normally instead.");
        return -1;
    }

    out->size = ctx.cr_total;
    copy_text(out->content_id, sizeof out->content_id, cid);
    memcpy(out->title_id, cid + 7, 9);
    out->title_id[9] = 0;
    copy_text(out->package_type, sizeof out->package_type, pkg_type);
    out->patch = (flags & 0x61100000u) != 0;
    if (strong_etag(ctx.etag)) copy_text(out->etag, sizeof out->etag, ctx.etag);
    if (ctx.modified[0] && curl_getdate(ctx.modified, NULL) >= 0)
        copy_text(out->modified, sizeof out->modified, ctx.modified);
    copy_text(out->disposition, sizeof out->disposition, ctx.disposition);
    memcpy(out->header, ctx.bytes, PKG_STREAM_HEADER_BYTES);
    out->header_len = PKG_STREAM_HEADER_BYTES;
    return 0;
}

/* ---- loopback HTTP/1.1 streaming server ---- */

static int send_all(int fd, const void *buf, size_t len, atomic_bool *cancelled) {
    const unsigned char *p = buf;
    size_t sent = 0;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    while (sent < len) {
        if (atomic_load(&server_stopping) || (cancelled && atomic_load(cancelled))) return -1;
        ssize_t n = send(fd, p + sent, len - sent, flags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static void send_simple_response(int fd, int status, const char *reason, const char *extra_headers) {
    char buf[512];
    int n = snprintf(buf, sizeof buf,
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Length: 0\r\n"
                     "Connection: close\r\n"
                     "%s\r\n",
                     status, reason, extra_headers ? extra_headers : "");
    if (n > 0 && (size_t)n < sizeof buf) (void)send_all(fd, buf, (size_t)n, NULL);
}

static int read_http_request(int fd, char *buf, size_t cap, size_t *out_len) {
    size_t used = 0;
    unsigned idle_polls = 0;
    while (used + 1 < cap) {
        if (atomic_load(&server_stopping)) return -1;
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        int ready = poll(&pfd, 1, 250);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (ready == 0) {
            if (++idle_polls >= PKG_STREAM_IDLE_SECS * 4) return 0;
            continue;
        }
        idle_polls = 0;
        ssize_t n = recv(fd, buf + used, cap - 1 - used, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        used += (size_t)n;
        buf[used] = 0;
        if (strstr(buf, "\r\n\r\n")) {
            *out_len = used;
            return 1;
        }
    }
    return -2; /* request headers too large */
}

static bool parse_byte_range(const char *value, int64_t total, int64_t *out_start, int64_t *out_end) {
    if (!value || strncmp(value, "bytes=", 6) || strchr(value, ',')) return false;
    const char *p = value + 6;
    char *after = NULL;
    int64_t start = 0, end = total - 1;
    if (*p == '-') {
        long long suffix = strtoll(p + 1, &after, 10);
        if (after == p + 1 || *after || suffix <= 0) return false;
        start = suffix >= total ? 0 : total - suffix;
    } else {
        start = strtoll(p, &after, 10);
        if (after == p || *after != '-') return false;
        if (after[1]) {
            char *tail = NULL;
            long long last = strtoll(after + 1, &tail, 10);
            if (tail == after + 1 || *tail || last < start) return false;
            if (last < end) end = last;
        }
    }
    if (start < 0 || start >= total || end < start) return false;
    *out_start = start;
    *out_end = end;
    return true;
}

typedef struct {
    CURL *handle;
    StreamSlot *slot;
    int client_fd;
    bool partial;
    bool keep_alive;
    bool response_started;
    bool client_failed;
    bool bad_response;
    int64_t req_start, req_end, total;
    int64_t slice_start, slice_expected, slice_received;
    long status;
    int64_t cr_start, cr_total;
    bool have_cr;
} SliceCtx;

static int slice_prereq(void *arg, char *remote, char *local, int rport, int lport) {
    (void)remote;
    (void)local;
    (void)rport;
    (void)lport;
    SliceCtx *ctx = arg;
    if (atomic_load(&server_stopping) || atomic_load(&ctx->slot->cancelled))
        return CURL_PREREQFUNC_ABORT;
    char *url = NULL;
    curl_easy_getinfo(ctx->handle, CURLINFO_EFFECTIVE_URL, &url);
    return link_stream_url_allowed(url) ? CURL_PREREQFUNC_OK : CURL_PREREQFUNC_ABORT;
}

static int slice_progress(void *arg, curl_off_t dt, curl_off_t dn, curl_off_t ut, curl_off_t un) {
    (void)dt;
    (void)dn;
    (void)ut;
    (void)un;
    SliceCtx *ctx = arg;
    return (atomic_load(&server_stopping) || atomic_load(&ctx->slot->cancelled) || ctx->client_failed) ? 1 : 0;
}

static size_t slice_headers(char *data, size_t size, size_t count, void *opaque) {
    SliceCtx *ctx = opaque;
    size_t n = size * count;
    if (n >= 5 && !strncmp(data, "HTTP/", 5)) {
        ctx->status = 0;
        ctx->have_cr = false;
        ctx->cr_start = ctx->cr_total = 0;
        const char *sp = memchr(data, ' ', n);
        if (sp) ctx->status = strtol(sp + 1, NULL, 10);
        return n;
    }
    const char *colon = memchr(data, ':', n);
    if (!colon) return n;
    size_t klen = (size_t)(colon - data);
    if (klen == 13 && !strncasecmp(data, "Content-Range", 13)) {
        char buf[128];
        trim_header_value(buf, sizeof buf, colon + 1, n - klen - 1);
        unsigned long long s = 0, e = 0, t = 0;
        if (!strncasecmp(buf, "bytes ", 6) &&
            sscanf(buf + 6, "%llu-%llu/%llu", &s, &e, &t) == 3 && e >= s && t > e) {
            ctx->have_cr = true;
            ctx->cr_start = (int64_t)s;
            ctx->cr_total = (int64_t)t;
        }
    }
    return n;
}

static bool send_stream_headers(SliceCtx *ctx) {
    char hdr[640];
    int64_t content_len = ctx->req_end - ctx->req_start + 1;
    int n;
    if (ctx->partial) {
        n = snprintf(hdr, sizeof hdr,
                     "HTTP/1.1 206 Partial Content\r\n"
                     "Content-Type: application/octet-stream\r\n"
                     "Accept-Ranges: bytes\r\n"
                     "ETag: \"%s\"\r\n"
                     "Last-Modified: Thu, 01 Jan 1970 00:00:01 GMT\r\n"
                     "Content-Range: bytes %lld-%lld/%lld\r\n"
                     "Content-Length: %lld\r\n"
                     "Connection: %s\r\n\r\n",
                     ctx->slot->token,
                     (long long)ctx->req_start, (long long)ctx->req_end, (long long)ctx->total,
                     (long long)content_len, ctx->keep_alive ? "keep-alive" : "close");
    } else {
        n = snprintf(hdr, sizeof hdr,
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: application/octet-stream\r\n"
                     "Accept-Ranges: bytes\r\n"
                     "ETag: \"%s\"\r\n"
                     "Last-Modified: Thu, 01 Jan 1970 00:00:01 GMT\r\n"
                     "Content-Length: %lld\r\n"
                     "Connection: %s\r\n\r\n",
                     ctx->slot->token,
                     (long long)content_len, ctx->keep_alive ? "keep-alive" : "close");
    }
    if (n <= 0 || (size_t)n >= sizeof hdr) return false;
    if (send_all(ctx->client_fd, hdr, (size_t)n, &ctx->slot->cancelled) != 0) {
        ctx->client_failed = true;
        return false;
    }
    ctx->response_started = true;
    return true;
}

static void slot_update_url(StreamSlot *slot, CURL *handle, char *active_url, size_t active_cap) {
    char *eff = NULL;
    if (curl_easy_getinfo(handle, CURLINFO_EFFECTIVE_URL, &eff) != CURLE_OK || !eff ||
        !eff[0] || strlen(eff) >= sizeof slot->url || !link_stream_url_allowed(eff))
        return;
    if (active_url && strcmp(active_url, eff))
        copy_text(active_url, active_cap, eff);
    pthread_mutex_lock(&stream_lock);
    if (slot->used && strcmp(slot->url, eff))
        copy_text(slot->url, sizeof slot->url, eff);
    pthread_mutex_unlock(&stream_lock);
}

static size_t slice_body(char *data, size_t size, size_t count, void *opaque) {
    SliceCtx *ctx = opaque;
    size_t n = size * count;
    if (atomic_load(&server_stopping) || atomic_load(&ctx->slot->cancelled) || ctx->client_failed)
        return 0;
    if (ctx->status >= 300 && ctx->status < 400) return n;
    if (ctx->status == 429 || ctx->status >= 500 ||
        ctx->status == 401 || ctx->status == 403 || ctx->status == 410 ||
        (ctx->status == 416 && ctx->slice_start < ctx->total))
        return 0;
    if (ctx->status != 206 || !ctx->have_cr || ctx->cr_start != ctx->slice_start ||
        ctx->cr_total != ctx->total) {
        ctx->bad_response = true;
        return 0;
    }
    if (!ctx->response_started && !send_stream_headers(ctx)) return 0;
    int64_t remaining = ctx->slice_expected - ctx->slice_received;
    if (remaining <= 0) {
        ctx->bad_response = true;
        return 0;
    }
    size_t to_send = (int64_t)n > remaining ? (size_t)remaining : n;
    if (send_all(ctx->client_fd, data, to_send, &ctx->slot->cancelled) != 0) {
        ctx->client_failed = true;
        return 0;
    }
    ctx->slice_received += (int64_t)to_send;
    atomic_fetch_add(&ctx->slot->bytes_received, (uint64_t)to_send);
    atomic_fetch_add(&ctx->slot->bytes_sent, (uint64_t)to_send);
    if (to_send < n) {
        ctx->bad_response = true;
        return 0;
    }
    return n;
}

/* Single-connection path: streams [start..end] in 16 MiB slices over one reused
 * CURL handle. Used for small BGFT header/metadata ranges, single-connection hosts
 * like 1fichier, or as a graceful fallback under low memory. */
static bool stream_range_single(StreamSlot *slot, const char *url, const char *fallback_url,
                                const char *source, int64_t total,
                                int client_fd, bool partial, bool keep_alive, int64_t start, int64_t end) {
    CURL *c = curl_easy_init();
    if (!c) {
        send_simple_response(client_fd, 502, "Bad Gateway", NULL);
        return false;
    }
    char active_url[sizeof ((Release *)0)->url];
    copy_text(active_url, sizeof active_url, url);
    bool using_fallback = false;
    bool refreshed_url = false;
    if (atomic_load(&slot->active_conns) <= 1)
        atomic_store(&slot->active_segments, 1);
    configure_upstream_base(c, active_url, source);
    curl_easy_setopt(c, CURLOPT_PREREQFUNCTION, slice_prereq);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, slice_headers);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, slice_body);
    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, slice_progress);

    SliceCtx ctx = {
        .handle = c,
        .slot = slot,
        .client_fd = client_fd,
        .partial = partial,
        .keep_alive = keep_alive,
        .req_start = start,
        .req_end = end,
        .total = total,
    };
    curl_easy_setopt(c, CURLOPT_PREREQDATA, &ctx);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, &ctx);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &ctx);
    curl_easy_setopt(c, CURLOPT_XFERINFODATA, &ctx);

    int64_t pos = start;
    unsigned retries = 0;
    bool ok = true;

    while (pos <= end && !atomic_load(&server_stopping) && !atomic_load(&slot->cancelled)) {
        uint64_t left = (uint64_t)(end - pos + 1);
        uint64_t chunk = left > PKG_STREAM_SLICE_BYTES ? PKG_STREAM_SLICE_BYTES : left;
        int64_t slice_end = pos + (int64_t)chunk - 1;

        ctx.slice_start = pos;
        ctx.slice_expected = (int64_t)chunk;
        ctx.slice_received = 0;
        ctx.status = 0;
        ctx.have_cr = false;
        ctx.cr_start = ctx.cr_total = 0;
        ctx.bad_response = false;

        char range_hdr[64];
        snprintf(range_hdr, sizeof range_hdr, "%lld-%lld", (long long)pos, (long long)slice_end);
        curl_easy_setopt(c, CURLOPT_URL, active_url);
        curl_easy_setopt(c, CURLOPT_RANGE, range_hdr);

        CURLcode rc = curl_easy_perform(c);
        pos += ctx.slice_received;

        if (ctx.client_failed || atomic_load(&server_stopping) || atomic_load(&slot->cancelled)) {
            ok = false;
            break;
        }
        if (rc == CURLE_OK && !ctx.bad_response && ctx.slice_received == (int64_t)chunk) {
            if (using_fallback && !refreshed_url) {
                slot_update_url(slot, c, active_url, sizeof active_url);
                refreshed_url = true;
            }
            retries = 0;
            continue;
        }

        if (!using_fallback && fallback_url && fallback_url[0] &&
            (ctx.status == 401 || ctx.status == 403 || ctx.status == 410)) {
            using_fallback = true;
            copy_text(active_url, sizeof active_url, fallback_url);
            continue;
        }

        /* Auth/expiry/not-found failures won't recover on retry. */
        bool spurious_416 = ctx.status == 416 && pos < total && slice_end < total &&
                            (!ctx.have_cr || ctx.cr_total == total);
        if (spurious_416 || ctx.status == 429) {
            char host[128] = "";
            link_host(active_url, host, sizeof host);
            host_rate_limit_record(host, 1);
        }
        bool fatal_http = ctx.status == 401 || ctx.status == 403 || ctx.status == 404 ||
                          ctx.status == 410 || (ctx.status == 416 && !spurious_416);
        if (fatal_http || ctx.bad_response || retries >= 3) {
            if (ctx.status) atomic_store(&slot->last_http_status, ctx.status);
            atomic_store(&slot->last_curl_code, (int)rc);
            ok = false;
            break;
        }
        retries++;
        uint64_t wait_ms = spurious_416 ? stream_416_cooldown_ms() : (uint64_t)retries * 250ULL;
        for (uint64_t ms = 0; ms < wait_ms && !atomic_load(&server_stopping) && !atomic_load(&slot->cancelled); ms += 50) {
            struct timespec backoff = {.tv_sec = 0, .tv_nsec = 50000000L};
            nanosleep(&backoff, NULL);
        }
    }

    OPENSSL_cleanse(active_url, sizeof active_url);
    curl_easy_cleanup(c);
    if (!ok && !ctx.response_started && !ctx.client_failed) {
        send_simple_response(client_fd, 502, "Bad Gateway", NULL);
    }
    return ok && ctx.response_started && keep_alive;
}

/* ---- Continuous sliding-window parallel ring buffer for direct PKG streams ---- */

typedef struct {
    unsigned char *buf;
    CURL *handle;
    StreamSlot *stream_slot;
    atomic_bool *abort_flag;
    bool in_multi;
    bool active;
    bool done;
    bool failed;
    bool bad_response;
    int64_t total;
    int64_t start;      /* File offset of byte 0 in `buf`. */
    int64_t expected;   /* Total bytes expected for this chunk (<= chunk_bytes). */
    int64_t received;   /* Bytes filled into `buf` so far (0..expected). */
    int64_t flushed;    /* Bytes from `buf` already written to client_fd (0..received). */
    int64_t req_start;  /* File offset requested in the current HTTP Range (supports mid-chunk resume). */
    long status;
    int64_t cr_start, cr_total;
    bool have_cr;
    unsigned retries;
    unsigned url_gen;
    uint64_t retry_after_ms;
} RingChunk;

static int ring_prereq(void *arg, char *remote, char *local, int rport, int lport) {
    (void)remote;
    (void)local;
    (void)rport;
    (void)lport;
    RingChunk *rc = arg;
    if (atomic_load(&server_stopping) || atomic_load(&rc->stream_slot->cancelled) ||
        atomic_load(rc->abort_flag))
        return CURL_PREREQFUNC_ABORT;
    char *url = NULL;
    curl_easy_getinfo(rc->handle, CURLINFO_EFFECTIVE_URL, &url);
    return link_stream_url_allowed(url) ? CURL_PREREQFUNC_OK : CURL_PREREQFUNC_ABORT;
}

static int ring_progress(void *arg, curl_off_t dt, curl_off_t dn, curl_off_t ut, curl_off_t un) {
    (void)dt;
    (void)dn;
    (void)ut;
    (void)un;
    RingChunk *rc = arg;
    return (atomic_load(&server_stopping) || atomic_load(&rc->stream_slot->cancelled) ||
            atomic_load(rc->abort_flag))
               ? 1
               : 0;
}

static size_t ring_headers(char *data, size_t size, size_t count, void *opaque) {
    RingChunk *rc = opaque;
    size_t n = size * count;
    if (n >= 5 && !strncmp(data, "HTTP/", 5)) {
        rc->status = 0;
        rc->have_cr = false;
        rc->cr_start = rc->cr_total = 0;
        const char *sp = memchr(data, ' ', n);
        if (sp) rc->status = strtol(sp + 1, NULL, 10);
        return n;
    }
    const char *colon = memchr(data, ':', n);
    if (!colon) return n;
    size_t klen = (size_t)(colon - data);
    if (klen == 13 && !strncasecmp(data, "Content-Range", 13)) {
        char buf[128];
        trim_header_value(buf, sizeof buf, colon + 1, n - klen - 1);
        unsigned long long s = 0, e = 0, t = 0;
        if (!strncasecmp(buf, "bytes ", 6) &&
            sscanf(buf + 6, "%llu-%llu/%llu", &s, &e, &t) == 3 && e >= s && t > e) {
            rc->have_cr = true;
            rc->cr_start = (int64_t)s;
            rc->cr_total = (int64_t)t;
        }
    }
    return n;
}

static size_t ring_body(char *data, size_t size, size_t count, void *opaque) {
    RingChunk *rc = opaque;
    size_t n = size * count;
    if (atomic_load(&server_stopping) || atomic_load(&rc->stream_slot->cancelled) ||
        atomic_load(rc->abort_flag))
        return 0;
    if (rc->status >= 300 && rc->status < 400) return n;
    if (rc->status == 429 || rc->status >= 500 ||
        rc->status == 401 || rc->status == 403 || rc->status == 410 ||
        (rc->status == 416 && rc->req_start < rc->total))
        return 0;
    if (rc->status != 206 || !rc->have_cr || rc->cr_start != rc->req_start ||
        rc->cr_total != rc->total) {
        rc->bad_response = true;
        return 0;
    }
    int64_t remaining = rc->expected - rc->received;
    if (remaining < (int64_t)n) {
        rc->bad_response = true;
        return 0;
    }
    memcpy(rc->buf + rc->received, data, n);
    rc->received += (int64_t)n;
    atomic_fetch_add(&rc->stream_slot->bytes_received, (uint64_t)n);
    return n;
}

static bool launch_ring_chunk(CURLM *multi, RingChunk *rc, const char *active_url, unsigned url_gen) {
    rc->req_start = rc->start + rc->received;
    int64_t req_end = rc->start + rc->expected - 1;
    rc->status = 0;
    rc->have_cr = false;
    rc->cr_start = rc->cr_total = 0;
    rc->bad_response = false;
    rc->failed = false;
    rc->url_gen = url_gen;

    char range_hdr[64];
    snprintf(range_hdr, sizeof range_hdr, "%lld-%lld", (long long)rc->req_start, (long long)req_end);
    curl_easy_setopt(rc->handle, CURLOPT_URL, active_url);
    curl_easy_setopt(rc->handle, CURLOPT_RANGE, range_hdr);
    if (curl_multi_add_handle(multi, rc->handle) != CURLM_OK)
        return false;
    rc->in_multi = true;
    return true;
}

static bool stream_range_parallel(StreamSlot *slot, const char *url, const char *fallback_url,
                                  const char *source, int64_t total,
                                  int client_fd, bool partial, bool keep_alive, int64_t start, int64_t end,
                                  unsigned start_conns, unsigned solo_conns, unsigned max_conns,
                                  uint64_t chunk_bytes, bool initial_paced) {
    unsigned n_slots = max_conns > PKG_STREAM_MAX_SEGMENTS ? PKG_STREAM_MAX_SEGMENTS : max_conns;
    if (chunk_bytes >= 12ULL * 1024ULL * 1024ULL && n_slots > 6U)
        n_slots = 6U;
    unsigned char *arena = alloc_ring_arena(&n_slots, &chunk_bytes);
    if (!arena || n_slots < 2) {
        free(arena);
        return stream_range_single(slot, url, fallback_url, source, total, client_fd, partial, keep_alive, start, end);
    }

    CURLM *multi = curl_multi_init();
    if (!multi) {
        free(arena);
        return stream_range_single(slot, url, fallback_url, source, total, client_fd, partial, keep_alive, start, end);
    }
    char active_url[sizeof ((Release *)0)->url];
    copy_text(active_url, sizeof active_url, url);
    bool using_fallback = false;
    bool refreshed_url = false;
    unsigned url_gen = 0;
    unsigned init_limit = start_conns < 1 ? 1 : (start_conns > n_slots ? n_slots : start_conns);
    unsigned solo_limit = solo_conns < init_limit ? init_limit : (solo_conns > n_slots ? n_slots : solo_conns);
    curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)init_limit);
    curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)init_limit);
    curl_multi_setopt(multi, CURLMOPT_PIPELINING, 0L);

    RingChunk ring[PKG_STREAM_MAX_SEGMENTS];
    memset(ring, 0, sizeof ring);
    atomic_bool abort_flag;
    atomic_init(&abort_flag, false);

    bool init_ok = true;
    for (unsigned i = 0; i < n_slots; i++) {
        ring[i].buf = arena + (size_t)i * (size_t)chunk_bytes;
        ring[i].stream_slot = slot;
        ring[i].abort_flag = &abort_flag;
        ring[i].total = total;
        ring[i].handle = curl_easy_init();
        if (!ring[i].handle) {
            init_ok = false;
            break;
        }
        configure_upstream_base(ring[i].handle, active_url, source);
        curl_easy_setopt(ring[i].handle, CURLOPT_PREREQFUNCTION, ring_prereq);
        curl_easy_setopt(ring[i].handle, CURLOPT_PREREQDATA, &ring[i]);
        curl_easy_setopt(ring[i].handle, CURLOPT_HEADERFUNCTION, ring_headers);
        curl_easy_setopt(ring[i].handle, CURLOPT_HEADERDATA, &ring[i]);
        curl_easy_setopt(ring[i].handle, CURLOPT_WRITEFUNCTION, ring_body);
        curl_easy_setopt(ring[i].handle, CURLOPT_WRITEDATA, &ring[i]);
        curl_easy_setopt(ring[i].handle, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(ring[i].handle, CURLOPT_XFERINFOFUNCTION, ring_progress);
        curl_easy_setopt(ring[i].handle, CURLOPT_XFERINFODATA, &ring[i]);
    }
    if (!init_ok) {
        OPENSSL_cleanse(active_url, sizeof active_url);
        for (unsigned i = 0; i < n_slots; i++)
            if (ring[i].handle) curl_easy_cleanup(ring[i].handle);
        curl_multi_cleanup(multi);
        free(arena);
        return stream_range_single(slot, url, fallback_url, source, total, client_fd, partial, keep_alive, start, end);
    }

    unsigned head = 0;
    unsigned in_ring = 0;
    unsigned active_limit = init_limit;
    unsigned safe_ceiling = n_slots;
    unsigned limit_hits[PKG_STREAM_MAX_SEGMENTS + 1] = {0};
    unsigned clean_chunks = 0;
    unsigned in_flight = 0;
    int64_t next_assign = start;
    bool response_started = false;
    bool client_failed = false;
    bool nonblock_on = false;
    int saved_flags = fcntl(client_fd, F_GETFL, 0);
    bool ok = true;
    uint64_t last_send_ms = monotonic_ms();
    uint64_t last_stepdown_ms = 0;
    uint64_t last_limit_ms = 0;
    uint64_t cooldown_until_ms = 0;
    uint64_t next_launch_ms = 0;
    uint64_t launch_gap_ms = initial_paced ? stream_launch_gap_base_ms() : 0;
    uint64_t target_large_chunk = stream_large_chunk_bytes();
    bool want_chunk_grow = false;
    uint64_t aimd_interval = stream_aimd_interval_ms();
    unsigned aimd_chunks = stream_aimd_chunks();
    int send_flags = 0;
#ifdef MSG_NOSIGNAL
    send_flags |= MSG_NOSIGNAL;
#endif
    atomic_store(&slot->active_segments, active_limit);
    atomic_store(&slot->active_chunk_mib, chunk_bytes_to_mib(chunk_bytes));
    atomic_store(&slot->active_ring_slots, n_slots);

    for (;;) {
        if (atomic_load(&server_stopping) || atomic_load(&slot->cancelled) || client_failed) {
            ok = false;
            break;
        }

        uint64_t now_ms = monotonic_ms();

        /* If an overlapping metadata/PlayGo connection lowered start_conns and has
         * since finished cleanly, restore the solo host ceiling immediately. */
        if (!want_chunk_grow && !last_limit_ms && active_limit < solo_limit &&
            atomic_load(&slot->active_conns) <= 1) {
            active_limit = solo_limit;
            atomic_store(&slot->active_segments, active_limit);
            curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_limit);
            curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_limit);
        }

        /* While waiting to upgrade to larger chunks, discard any unstarted trailing
         * small chunks immediately instead of burning extra requests retrying them. */
        while (want_chunk_grow && in_ring > 0) {
            unsigned tail_idx = (head + in_ring - 1) % n_slots;
            RingChunk *tail = &ring[tail_idx];
            if (tail->in_multi || tail->done || tail->received > 0) break;
            next_assign = tail->start;
            tail->active = false;
            tail->failed = false;
            tail->retries = 0;
            tail->retry_after_ms = 0;
            in_ring--;
        }

        /* 1. Relaunch any failed chunks in strict ring order BEFORE assigning new
         * tail chunks so lower-offset chunks are never starved behind newer ones.
         * Always prioritize ring[head] (k == 0) so PS4 BGFT never hits its ~20s
         * read timeout. */
        bool head_failed = in_ring > 0 && ring[head].failed;
        bool any_backoff = (now_ms < cooldown_until_ms);
        for (unsigned k = 0; k < in_ring; k++) {
            if (head_failed && k > 0) break;
            unsigned idx = (head + k) % n_slots;
            RingChunk *rc = &ring[idx];
            if (!rc->failed) continue;
            bool ready = (k == 0)
                             ? (now_ms >= rc->retry_after_ms)
                             : (now_ms >= cooldown_until_ms && now_ms >= rc->retry_after_ms &&
                                now_ms >= next_launch_ms && in_flight < active_limit);
            if (ready) {
                if (!launch_ring_chunk(multi, rc, active_url, url_gen)) {
                    ok = false;
                    break;
                }
                in_flight++;
                if (k == 0) head_failed = false;
                if (launch_gap_ms > 0) {
                    next_launch_ms = now_ms + launch_gap_ms;
                    any_backoff = true;
                    break;
                }
            } else {
                any_backoff = true;
            }
        }
        if (!ok) break;

        /* 2. Fill ring up to active_limit with consecutive new chunks.
         * Never let background slots steal RPM tokens while ring[head] is failed. */
        while (!want_chunk_grow && !head_failed && now_ms >= cooldown_until_ms && now_ms >= next_launch_ms &&
               in_ring < active_limit && next_assign <= end) {
            unsigned idx = (head + in_ring) % n_slots;
            RingChunk *rc = &ring[idx];
            uint64_t left = (uint64_t)(end - next_assign + 1);
            uint64_t len = left > chunk_bytes ? chunk_bytes : left;
            rc->active = true;
            rc->done = false;
            rc->failed = false;
            rc->bad_response = false;
            rc->start = next_assign;
            rc->expected = (int64_t)len;
            rc->received = 0;
            rc->flushed = 0;
            rc->retries = 0;
            rc->retry_after_ms = 0;
            if (!launch_ring_chunk(multi, rc, active_url, url_gen)) {
                ok = false;
                break;
            }
            next_assign += (int64_t)len;
            in_ring++;
            in_flight++;
            if (launch_gap_ms > 0) {
                next_launch_ms = now_ms + launch_gap_ms;
                break;
            }
        }
        if (!ok) break;
        if (launch_gap_ms > 0 && now_ms < next_launch_ms &&
            !want_chunk_grow && !head_failed && in_ring < active_limit && next_assign <= end)
            any_backoff = true;

        /* 3. Drive libcurl multi-handle. */
        int running = 0;
        if (in_flight > 0) {
            CURLMcode mrc = curl_multi_perform(multi, &running);
            if (mrc != CURLM_OK) {
                ok = false;
                break;
            }
            int msgs = 0;
            CURLMsg *msg = NULL;
            while ((msg = curl_multi_info_read(multi, &msgs))) {
                if (msg->msg != CURLMSG_DONE) continue;
                RingChunk *rc = NULL;
                for (unsigned i = 0; i < n_slots; i++) {
                    if (ring[i].handle == msg->easy_handle) {
                        rc = &ring[i];
                        break;
                    }
                }
                if (!rc) continue;
                curl_multi_remove_handle(multi, rc->handle);
                rc->in_multi = false;
                if (in_flight > 0) in_flight--;

                bool large_chunks = chunk_bytes >= 8ULL * 1024ULL * 1024ULL;
#ifdef ORBIT_TEST
                if (target_large_chunk > 0 && chunk_bytes >= target_large_chunk)
                    large_chunks = true;
#endif
                CURLcode res = msg->data.result;
                if (res == CURLE_OK && !rc->bad_response && rc->received == rc->expected) {
                    if (using_fallback && !refreshed_url) {
                        slot_update_url(slot, rc->handle, active_url, sizeof active_url);
                        refreshed_url = true;
                    }
                    rc->done = true;
                    rc->retries = 0;
                    clean_chunks++;
                    uint64_t base_gap = stream_launch_gap_base_ms();
                    if (large_chunks) {
                        /* Isolated transient 416s should never accumulate across
                         * healthy multi-MB chunks to collapse concurrency. */
                        if (active_limit <= PKG_STREAM_MAX_SEGMENTS && limit_hits[active_limit] > 0)
                            limit_hits[active_limit]--;
                        if (clean_chunks >= 2U && launch_gap_ms > base_gap)
                            launch_gap_ms = base_gap;
                    }
                    uint64_t up_now = monotonic_ms();
                    unsigned need_chunks = active_limit * 2U;
                    if (need_chunks < 2U) need_chunks = 2U;
                    if (large_chunks && need_chunks > 2U)
                        need_chunks = 2U;
                    if (need_chunks > aimd_chunks) need_chunks = aimd_chunks;
                    uint64_t eff_aimd = aimd_interval;
#ifndef ORBIT_TEST
                    if (large_chunks && eff_aimd > 20000ULL) eff_aimd = 20000ULL;
#endif
                    if (clean_chunks >= need_chunks &&
                        (!last_limit_ms || up_now - last_limit_ms >= eff_aimd)) {
                        unsigned active_c = atomic_load(&slot->active_conns);
                        unsigned mult = active_c > 1 ? active_c : 1;
                        char host[128] = "";
                        link_host(active_url, host, sizeof host);
                        if (launch_gap_ms > base_gap)
                            launch_gap_ms = base_gap;
                        if (active_limit < safe_ceiling) {
                            active_limit++;
                            clean_chunks = 0;
                            last_limit_ms = up_now;
                            if (active_limit == 2)
                                limit_hits[2] = 0;
                            else if (active_limit <= PKG_STREAM_MAX_SEGMENTS && limit_hits[active_limit] > 0)
                                limit_hits[active_limit]--;
                            unsigned total_ok = active_limit * mult;
                            if (total_ok > PKG_STREAM_MAX_SEGMENTS) total_ok = PKG_STREAM_MAX_SEGMENTS;
                            host_rate_limit_success(host, total_ok);
                            atomic_store(&slot->active_segments, active_limit);
                            curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_limit);
                            curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_limit);
                        } else {
                            unsigned total_ok = active_limit * mult;
                            if (total_ok > PKG_STREAM_MAX_SEGMENTS) total_ok = PKG_STREAM_MAX_SEGMENTS;
                            host_rate_limit_success(host, total_ok);
                            uint64_t ceil_wait = large_chunks ? eff_aimd : eff_aimd * 2ULL;
                            if (safe_ceiling < n_slots &&
                                (!last_limit_ms || up_now - last_limit_ms >= ceil_wait)) {
                                safe_ceiling++;
                                if (safe_ceiling <= PKG_STREAM_MAX_SEGMENTS && limit_hits[safe_ceiling] > 0)
                                    limit_hits[safe_ceiling]--;
                                clean_chunks = 0;
                                last_limit_ms = up_now;
                            }
                        }
                    }
                    continue;
                }

                if ((rc->status == 401 || rc->status == 403 || rc->status == 410)) {
                    if (rc->url_gen < url_gen) {
                        /* Stale response from an expired target before switching URLs. */
                        rc->bad_response = false;
                        rc->failed = true;
                        rc->retry_after_ms = monotonic_ms();
                        any_backoff = true;
                        continue;
                    }
                    if (!using_fallback && fallback_url && fallback_url[0]) {
                        using_fallback = true;
                        url_gen++;
                        copy_text(active_url, sizeof active_url, fallback_url);
                        rc->bad_response = false;
                        rc->failed = true;
                        rc->retry_after_ms = monotonic_ms();
                        any_backoff = true;
                        continue;
                    }
                }

                bool rate_limited = rc->status == 429 || rc->status == 503;
                bool spurious_416 = rc->status == 416 && rc->req_start < rc->total &&
                                    (rc->start + rc->expected - 1) < rc->total &&
                                    (!rc->have_cr || rc->cr_total == rc->total);
                unsigned pressure_retries = large_chunks ? 2U : 1U;
                bool conn_pressure = (res == CURLE_RECV_ERROR || res == CURLE_GOT_NOTHING ||
                                      res == CURLE_COULDNT_CONNECT) &&
                                     rc->retries >= pressure_retries;
                uint64_t step_now = monotonic_ms();
                if (spurious_416) {
                    atomic_store(&slot->rate_limit_status, 416);
                    atomic_fetch_add(&slot->rate_limit_hits, 1);
                    if (step_now >= cooldown_until_ms) {
                        cooldown_until_ms = step_now + stream_416_cooldown_ms();
                        next_launch_ms = cooldown_until_ms;
                        clean_chunks = 0;
                        last_limit_ms = step_now;
                        uint64_t base_gap = stream_launch_gap_base_ms();
                        if (launch_gap_ms < base_gap)
                            launch_gap_ms = base_gap;
                        else if (launch_gap_ms < base_gap * 2ULL)
                            launch_gap_ms = base_gap * 2ULL;

                        char host[128] = "";
                        link_host(active_url, host, sizeof host);
                        if (target_large_chunk > chunk_bytes &&
                            (uint64_t)(end - next_assign + 1) >= chunk_bytes * 2ULL) {
                            /* Small chunks tripped an RPM rate limit: upgrade chunk size
                             * first and start gently at 4 connections so the spent RPM
                             * bucket recovers before AIMD climbs 4 -> 5 -> 6. */
                            want_chunk_grow = true;
                            unsigned cap = active_limit > 4U ? 4U : (active_limit < 2U ? 2U : active_limit);
                            host_rate_limit_record(host, cap);
                            if (active_limit > 4U) {
                                active_limit = 4U;
                                atomic_store(&slot->active_segments, active_limit);
                                curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_limit);
                                curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_limit);
                            }
                        } else if (large_chunks) {
                            /* On large chunks each request spans ~20-40s, so isolated
                             * edge 416s only need backoff; require 3 unrecovered hits
                             * before stepping down by 1 (and 4 before dropping to 1). */
                            if (active_limit <= PKG_STREAM_MAX_SEGMENTS)
                                limit_hits[active_limit]++;
                            unsigned need_hits = active_limit > 2U ? 3U : 4U;
                            if (active_limit > 1U && active_limit <= PKG_STREAM_MAX_SEGMENTS &&
                                limit_hits[active_limit] >= need_hits) {
                                if (active_limit > 2U && active_limit - 1U < safe_ceiling)
                                    safe_ceiling = active_limit - 1U;
                                active_limit--;
                                unsigned active_c = atomic_load(&slot->active_conns);
                                unsigned total_safe = active_limit * (active_c > 1 ? active_c : 1);
                                if (total_safe > PKG_STREAM_MAX_SEGMENTS) total_safe = PKG_STREAM_MAX_SEGMENTS;
                                if (total_safe >= 2U || (active_c <= 1 && limit_hits[2] >= 4U))
                                    host_rate_limit_record(host, total_safe);
                                atomic_store(&slot->active_segments, active_limit);
                                curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_limit);
                                curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_limit);
                            } else {
                                unsigned active_c = atomic_load(&slot->active_conns);
                                unsigned total_cap = active_limit * (active_c > 1 ? active_c : 1);
                                if (total_cap > 6U) total_cap = 6U;
                                host_rate_limit_record(host, total_cap);
                            }
                        } else {
                            if (active_limit <= PKG_STREAM_MAX_SEGMENTS)
                                limit_hits[active_limit]++;
                            if (active_limit > 2 && active_limit <= PKG_STREAM_MAX_SEGMENTS &&
                                limit_hits[active_limit] >= 2 && active_limit - 1 < safe_ceiling)
                                safe_ceiling = active_limit - 1;
                            bool need_step = active_limit > 2 || (active_limit == 2 && limit_hits[2] >= 2);
                            if (need_step) {
                                active_limit = step_down_conns(active_limit);
                                unsigned active_c = atomic_load(&slot->active_conns);
                                unsigned total_safe = active_limit * (active_c > 1 ? active_c : 1);
                                if (total_safe > PKG_STREAM_MAX_SEGMENTS) total_safe = PKG_STREAM_MAX_SEGMENTS;
                                if (total_safe >= 2 || (active_c <= 1 && limit_hits[2] >= 2))
                                    host_rate_limit_record(host, total_safe);
                                atomic_store(&slot->active_segments, active_limit);
                                curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_limit);
                                curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_limit);
                            }
                        }
                    }
                } else if (rate_limited || (conn_pressure && active_limit > 1)) {
                    if (rate_limited) {
                        atomic_store(&slot->rate_limit_status, rc->status);
                        atomic_fetch_add(&slot->rate_limit_hits, 1);
                    }
                    if (active_limit > 1 && (!last_stepdown_ms || step_now - last_stepdown_ms >= 500ULL)) {
                        last_stepdown_ms = step_now;
                        clean_chunks = 0;
                        last_limit_ms = step_now;
                        if (rate_limited && active_limit <= PKG_STREAM_MAX_SEGMENTS)
                            limit_hits[active_limit]++;
                        if (rate_limited && active_limit > 2 && active_limit <= PKG_STREAM_MAX_SEGMENTS &&
                            limit_hits[active_limit] >= 2 && active_limit - 1 < safe_ceiling)
                            safe_ceiling = active_limit - 1;
                        bool can_step = active_limit > 2 ||
                                        (conn_pressure && !large_chunks) ||
                                        (rate_limited && active_limit == 2 && limit_hits[2] >= 2);
                        if (can_step) {
                            active_limit = (conn_pressure && large_chunks && active_limit > 2U)
                                               ? active_limit - 1U
                                               : step_down_conns(active_limit);
                            unsigned active_c = atomic_load(&slot->active_conns);
                            unsigned total_safe = active_limit * (active_c > 1 ? active_c : 1);
                            if (total_safe > PKG_STREAM_MAX_SEGMENTS) total_safe = PKG_STREAM_MAX_SEGMENTS;
                            if (rate_limited && (total_safe >= 2 || (active_c <= 1 && limit_hits[2] >= 2))) {
                                char host[128] = "";
                                link_host(active_url, host, sizeof host);
                                host_rate_limit_record(host, total_safe);
                            }
                            atomic_store(&slot->active_segments, active_limit);
                            curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_limit);
                            curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_limit);
                        }
                    }
                }

                bool fatal_http = rc->status == 401 || rc->status == 403 || rc->status == 404 ||
                                  rc->status == 410 || (rc->status == 416 && !spurious_416);
                unsigned max_retries = rate_limited ? 6U : (spurious_416 ? 10U : 3U);
                if (fatal_http || rc->bad_response || rc->retries >= max_retries) {
                    if (rc->status) atomic_store(&slot->last_http_status, rc->status);
                    atomic_store(&slot->last_curl_code, (int)res);
                    ok = false;
                    break;
                }
                rc->retries++;
                rc->failed = true;
                if (spurious_416) {
                    uint64_t cd = stream_416_cooldown_ms();
                    rc->retry_after_ms = (rc == &ring[head])
                                             ? (monotonic_ms() + (cd / 2ULL > 100ULL ? cd / 2ULL : cd))
                                             : cooldown_until_ms;
                } else {
                    uint64_t delay = (uint64_t)rc->retries * 300ULL;
                    if (delay > 2000ULL) delay = 2000ULL;
                    rc->retry_after_ms = monotonic_ms() + delay;
                }
                any_backoff = true;
            }
        }
        if (!ok) break;

        /* 4. Flush contiguous in-order bytes from `ring[head]` straight to client_fd. */
        bool need_pollout = false;
        bool freed_slot = false;
        while (in_ring > 0) {
            RingChunk *h = &ring[head];
            if (h->received > h->flushed) {
                if (!response_started) {
                    SliceCtx hdr_ctx = {
                        .slot = slot,
                        .client_fd = client_fd,
                        .partial = partial,
                        .keep_alive = keep_alive,
                        .req_start = start,
                        .req_end = end,
                        .total = total,
                    };
                    if (!send_stream_headers(&hdr_ctx)) {
                        client_failed = true;
                        ok = false;
                        break;
                    }
                    response_started = true;
                    last_send_ms = monotonic_ms();
                    if (saved_flags >= 0 && fcntl(client_fd, F_SETFL, saved_flags | O_NONBLOCK) == 0)
                        nonblock_on = true;
                }

                while (h->flushed < h->received) {
                    size_t avail = (size_t)(h->received - h->flushed);
                    ssize_t n = send(client_fd, h->buf + h->flushed, avail, send_flags);
                    if (n > 0) {
                        h->flushed += (int64_t)n;
                        atomic_fetch_add(&slot->bytes_sent, (uint64_t)n);
                        last_send_ms = monotonic_ms();
                        continue;
                    }
                    if (n < 0 && errno == EINTR) continue;
                    if (nonblock_on && n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        need_pollout = true;
                        if (monotonic_ms() - last_send_ms >= 30000ULL) {
                            client_failed = true;
                            ok = false;
                        }
                        break;
                    }
                    client_failed = true;
                    ok = false;
                    break;
                }
                if (!ok || need_pollout) break;
            }

            if (h->done && h->flushed == h->expected) {
                h->active = false;
                h->done = false;
                head = (head + 1) % n_slots;
                in_ring--;
                freed_slot = true;
                continue;
            }
            break;
        }
        if (!ok) break;

        /* 5. All requested bytes flushed cleanly? */
        if (in_ring == 0 && next_assign > end) break;

        /* 5b. Discard unstarted trailing chunks and upgrade in-place once active small chunks drain. */
        while (want_chunk_grow && in_ring > 0) {
            unsigned tail_idx = (head + in_ring - 1) % n_slots;
            RingChunk *tail = &ring[tail_idx];
            if (tail->in_multi || tail->done || tail->received > 0) break;
            next_assign = tail->start;
            tail->active = false;
            tail->failed = false;
            tail->retries = 0;
            tail->retry_after_ms = 0;
            in_ring--;
        }
        if (want_chunk_grow && in_ring == 0 && next_assign <= end) {
            want_chunk_grow = false;
            uint64_t rem_bytes = (uint64_t)(end - next_assign + 1);
            uint64_t desired_chunk = target_large_chunk;
            while (desired_chunk > chunk_bytes && rem_bytes < desired_chunk * 2ULL)
                desired_chunk /= 2ULL;
            if (desired_chunk > chunk_bytes) {
                unsigned desired_slots = (desired_chunk >= 12ULL * 1024ULL * 1024ULL && n_slots > 6U) ? 6U : n_slots;
                uint64_t actual_chunk = desired_chunk;
                unsigned actual_slots = desired_slots;
                unsigned char *new_arena = alloc_ring_arena(&actual_slots, &actual_chunk);
                if (new_arena && actual_chunk > chunk_bytes) {
                    for (unsigned i = actual_slots; i < n_slots; i++) {
                        if (ring[i].handle) {
                            curl_easy_cleanup(ring[i].handle);
                            ring[i].handle = NULL;
                        }
                    }
                    free(arena);
                    arena = new_arena;
                    n_slots = actual_slots;
                    chunk_bytes = actual_chunk;
                    head = 0;
                    for (unsigned i = 0; i < n_slots; i++)
                        ring[i].buf = arena + (size_t)i * (size_t)chunk_bytes;
                    active_limit = n_slots > 4U ? 4U : n_slots;
                    solo_limit = active_limit;
                    safe_ceiling = n_slots;
                    memset(limit_hits, 0, sizeof limit_hits);
                    clean_chunks = 0;
                    launch_gap_ms = stream_launch_gap_base_ms();
                    last_limit_ms = monotonic_ms();
                    next_launch_ms = last_limit_ms;
                    atomic_store(&slot->active_segments, active_limit);
                    atomic_store(&slot->active_chunk_mib, chunk_bytes_to_mib(chunk_bytes));
                    atomic_store(&slot->active_ring_slots, n_slots);
                    curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_limit);
                    curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_limit);
                    continue;
                }
                free(new_arena);
            }
        }

        /* If we freed a slot and more bytes remain, immediately dispatch the next chunk. */
        if (freed_slot && !want_chunk_grow && in_ring < active_limit && next_assign <= end &&
            monotonic_ms() >= next_launch_ms)
            continue;

        /* 6. Wait for upstream sockets and/or client writability. */
        struct curl_waitfd extra = {.fd = client_fd, .events = CURL_WAIT_POLLOUT, .revents = 0};
        int timeout_ms = any_backoff ? 25 : 50;
        CURLMcode prc = curl_multi_poll(multi, need_pollout ? &extra : NULL,
                                        need_pollout ? 1U : 0U, timeout_ms, NULL);
        if (prc != CURLM_OK) {
            ok = false;
            break;
        }
    }

    OPENSSL_cleanse(active_url, sizeof active_url);
    atomic_store(&abort_flag, true);
    if (nonblock_on && saved_flags >= 0)
        (void)fcntl(client_fd, F_SETFL, saved_flags);

    for (unsigned i = 0; i < n_slots; i++) {
        if (ring[i].in_multi) curl_multi_remove_handle(multi, ring[i].handle);
        if (ring[i].handle) curl_easy_cleanup(ring[i].handle);
    }
    curl_multi_cleanup(multi);
    free(arena);

    if (!ok && !response_started && !client_failed) {
        send_simple_response(client_fd, 502, "Bad Gateway", NULL);
    }
    return ok && response_started && keep_alive;
}

static uint64_t stream_chunk_size(const char *url, bool *out_paced) {
    if (out_paced) *out_paced = false;
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_STREAM_CHUNK_BYTES");
    if (env && *env) {
        char *end = NULL;
        unsigned long long v = strtoull(env, &end, 10);
        if (end != env && !*end && v >= 16384ULL && v <= 4ULL * 1024ULL * 1024ULL)
            return (uint64_t)v;
    }
#endif
    char host[128] = "";
    link_host(url, host, sizeof host);
    if (host_rate_limit_limited(host)) {
        if (out_paced) *out_paced = true;
        return 16ULL * 1024ULL * 1024ULL;
    }
    return PKG_STREAM_CHUNK_BYTES;
}

/* Streams [start..end] from upstream to client_fd. Uses the parallel sliding-window
 * ring buffer for large ranges when enabled, and the single-handle path for small
 * metadata probes or single-connection hosts. */
static bool stream_range(StreamSlot *slot, const char *url, const char *fallback_url,
                         const char *source, int64_t total,
                         unsigned max_conns, int client_fd, bool partial, bool keep_alive,
                         int64_t start, int64_t end) {
    bool paced = false;
    uint64_t chunk_bytes = stream_chunk_size(url, &paced);
    uint64_t req_len = (uint64_t)(end - start + 1);
    while (chunk_bytes > PKG_STREAM_CHUNK_BYTES && req_len < chunk_bytes * 2ULL)
        chunk_bytes /= 2ULL;
    unsigned active_c = atomic_load(&slot->active_conns);
    unsigned max_segs = max_conns > PKG_STREAM_MAX_SEGMENTS ? PKG_STREAM_MAX_SEGMENTS : max_conns;
    if ((source && !strcmp(source, "1fichier")) || onefichier_url(url))
        max_segs = 1;
    char host[128] = "";
    link_host(url, host, sizeof host);
    unsigned solo_segs = host_rate_limit_cap(host, max_segs);
    unsigned start_segs = solo_segs;
    if (active_c > 1 && start_segs > 1) {
        start_segs /= active_c;
        if (!start_segs) start_segs = 1;
    }
    if (max_segs >= 2 && req_len >= chunk_bytes * 2ULL) {
        return stream_range_parallel(slot, url, fallback_url, source, total, client_fd, partial, keep_alive,
                                     start, end, start_segs, solo_segs, max_segs, chunk_bytes, paced);
    }
    return stream_range_single(slot, url, fallback_url, source, total, client_fd, partial, keep_alive, start, end);
}

static StreamSlot *acquire_slot(const char *token, char *url_out, size_t url_cap,
                                char *fallback_out, size_t fallback_cap,
                                char *src_out, size_t src_cap, int64_t *size_out,
                                unsigned *max_conns_out,
                                unsigned char *hdr_out, size_t *hdr_len_out) {
    if (!token || strlen(token) != 64 || strspn(token, "0123456789abcdef") != 64) return NULL;
    StreamSlot *found = NULL;
    pthread_mutex_lock(&stream_lock);
    for (int i = 0; i < PKG_STREAM_SLOTS; i++) {
        if (slots[i].used && !atomic_load(&slots[i].cancelled) &&
            CRYPTO_memcmp(slots[i].token, token, 64) == 0) {
            found = &slots[i];
            atomic_fetch_add(&found->active_conns, 1);
            copy_text(url_out, url_cap, found->url);
            copy_text(fallback_out, fallback_cap, found->fallback_url);
            copy_text(src_out, src_cap, found->source);
            *size_out = found->size;
            *max_conns_out = found->max_connections ? found->max_connections : 1;
            *hdr_len_out = found->header_len;
            if (found->header_len) memcpy(hdr_out, found->header, found->header_len);
            break;
        }
    }
    pthread_mutex_unlock(&stream_lock);
    return found;
}

static void release_slot(StreamSlot *slot) {
    if (!slot) return;
    pthread_mutex_lock(&stream_lock);
    if (atomic_fetch_sub(&slot->active_conns, 1) == 1)
        pthread_cond_broadcast(&stream_cond);
    pthread_mutex_unlock(&stream_lock);
}

static void *connection_worker(void *arg) {
    int fd = (int)(intptr_t)arg;
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    int sndbuf = 512 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    struct timeval tv = {.tv_sec = 30, .tv_usec = 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    char *req = malloc(PKG_STREAM_MAX_REQ);
    if (!req) {
        close(fd);
        atomic_fetch_sub(&conn_count, 1);
        return NULL;
    }

    for (unsigned served = 0; served < PKG_STREAM_MAX_KEEPALIVE && !atomic_load(&server_stopping); served++) {
        size_t req_len = 0;
        int got = read_http_request(fd, req, PKG_STREAM_MAX_REQ, &req_len);
        if (got != 1) break;

        /* Parse request line: METHOD /pkg/<64-hex>.pkg HTTP/1.x */
        char *line_end = strstr(req, "\r\n");
        if (!line_end) break;
        *line_end = 0;
        char method[16] = "", path[256] = "", version[16] = "";
        if (sscanf(req, "%15s %255s %15s", method, path, version) != 3) {
            send_simple_response(fd, 400, "Bad Request", NULL);
            break;
        }
        bool is_head = !strcmp(method, "HEAD");
        bool is_get = !strcmp(method, "GET");
        if (!is_head && !is_get) {
            send_simple_response(fd, 405, "Method Not Allowed", "Allow: GET, HEAD\r\n");
            break;
        }
        /* Strip any query string BGFT may append. */
        char *q = strchr(path, '?');
        if (q) *q = 0;

        char token[65] = "";
        if (strncmp(path, "/pkg/", 5) != 0 || strlen(path) != 5 + 64 + 4 ||
            strcmp(path + 5 + 64, ".pkg") != 0) {
            send_simple_response(fd, 404, "Not Found", NULL);
            break;
        }
        memcpy(token, path + 5, 64);
        token[64] = 0;

        /* Scan headers for Range and Connection. */
        char range_hdr[128] = "";
        bool keep_alive = !strcmp(version, "HTTP/1.1");
        char *cur = line_end + 2;
        while (cur && *cur && !(cur[0] == '\r' && cur[1] == '\n')) {
            char *next = strstr(cur, "\r\n");
            if (!next) break;
            size_t len = (size_t)(next - cur);
            const char *colon = memchr(cur, ':', len);
            if (colon) {
                size_t klen = (size_t)(colon - cur);
                char val[128];
                trim_header_value(val, sizeof val, colon + 1, len - klen - 1);
                if (klen == 5 && !strncasecmp(cur, "Range", 5))
                    copy_text(range_hdr, sizeof range_hdr, val);
                else if (klen == 10 && !strncasecmp(cur, "Connection", 10)) {
                    if (!strcasecmp(val, "close")) keep_alive = false;
                    else if (!strcasecmp(val, "keep-alive")) keep_alive = true;
                }
            }
            cur = next + 2;
        }

        char upstream_url[sizeof ((Release *)0)->url] = "";
        char fallback_url[sizeof ((Release *)0)->url] = "";
        char upstream_source[16] = "";
        int64_t total = 0;
        unsigned max_conns = 1;
        unsigned char cached_hdr[PKG_STREAM_HEADER_BYTES];
        size_t cached_len = 0;
        StreamSlot *slot = acquire_slot(token, upstream_url, sizeof upstream_url,
                                        fallback_url, sizeof fallback_url,
                                        upstream_source, sizeof upstream_source,
                                        &total, &max_conns, cached_hdr, &cached_len);
        if (!slot || total <= 0) {
            if (slot) release_slot(slot);
            OPENSSL_cleanse(upstream_url, sizeof upstream_url);
            OPENSSL_cleanse(fallback_url, sizeof fallback_url);
            /* BGFT may retry a paused task while Orbit is starting or probing the
             * upstream link; answer 503 so it retries instead of aborting the task. */
            send_simple_response(fd, 503, "Service Unavailable", "Retry-After: 2\r\n");
            break;
        }

        int64_t start = 0, end = total - 1;
        bool partial = range_hdr[0] != 0;
        if (partial && !parse_byte_range(range_hdr, total, &start, &end)) {
            char extra[96];
            snprintf(extra, sizeof extra, "Content-Range: bytes */%lld\r\n", (long long)total);
            send_simple_response(fd, 416, "Range Not Satisfiable", extra);
            OPENSSL_cleanse(upstream_url, sizeof upstream_url);
            OPENSSL_cleanse(fallback_url, sizeof fallback_url);
            release_slot(slot);
            break;
        }

        bool cont = false;
        if (is_head) {
            char hdr[640];
            int64_t clen = end - start + 1;
            int n;
            if (partial) {
                n = snprintf(hdr, sizeof hdr,
                             "HTTP/1.1 206 Partial Content\r\n"
                             "Content-Type: application/octet-stream\r\n"
                             "Accept-Ranges: bytes\r\n"
                             "ETag: \"%s\"\r\n"
                             "Last-Modified: Thu, 01 Jan 1970 00:00:01 GMT\r\n"
                             "Content-Range: bytes %lld-%lld/%lld\r\n"
                             "Content-Length: %lld\r\n"
                             "Connection: %s\r\n\r\n",
                             token,
                             (long long)start, (long long)end, (long long)total,
                             (long long)clen, keep_alive ? "keep-alive" : "close");
            } else {
                n = snprintf(hdr, sizeof hdr,
                             "HTTP/1.1 200 OK\r\n"
                             "Content-Type: application/octet-stream\r\n"
                             "Accept-Ranges: bytes\r\n"
                             "ETag: \"%s\"\r\n"
                             "Last-Modified: Thu, 01 Jan 1970 00:00:01 GMT\r\n"
                             "Content-Length: %lld\r\n"
                             "Connection: %s\r\n\r\n",
                             token,
                             (long long)total, keep_alive ? "keep-alive" : "close");
            }
            cont = n > 0 && (size_t)n < sizeof hdr &&
                   send_all(fd, hdr, (size_t)n, &slot->cancelled) == 0 && keep_alive;
        } else if (cached_len > 0 && end < (int64_t)cached_len) {
            /* Fast path: BGFT's PKG header probe answered directly from cached prefix. */
            char hdr[640];
            int64_t clen = end - start + 1;
            int n;
            if (partial) {
                n = snprintf(hdr, sizeof hdr,
                             "HTTP/1.1 206 Partial Content\r\n"
                             "Content-Type: application/octet-stream\r\n"
                             "Accept-Ranges: bytes\r\n"
                             "ETag: \"%s\"\r\n"
                             "Last-Modified: Thu, 01 Jan 1970 00:00:01 GMT\r\n"
                             "Content-Range: bytes %lld-%lld/%lld\r\n"
                             "Content-Length: %lld\r\n"
                             "Connection: %s\r\n\r\n",
                             token,
                             (long long)start, (long long)end, (long long)total,
                             (long long)clen, keep_alive ? "keep-alive" : "close");
            } else {
                n = snprintf(hdr, sizeof hdr,
                             "HTTP/1.1 200 OK\r\n"
                             "Content-Type: application/octet-stream\r\n"
                             "Accept-Ranges: bytes\r\n"
                             "ETag: \"%s\"\r\n"
                             "Last-Modified: Thu, 01 Jan 1970 00:00:01 GMT\r\n"
                             "Content-Length: %lld\r\n"
                             "Connection: %s\r\n\r\n",
                             token,
                             (long long)clen, keep_alive ? "keep-alive" : "close");
            }
            if (n > 0 && (size_t)n < sizeof hdr &&
                send_all(fd, hdr, (size_t)n, &slot->cancelled) == 0 &&
                send_all(fd, cached_hdr + start, (size_t)clen, &slot->cancelled) == 0) {
                atomic_fetch_add(&slot->bytes_sent, (uint64_t)clen);
                cont = keep_alive;
            }
        } else {
            cont = stream_range(slot, upstream_url, fallback_url, upstream_source, total, max_conns,
                                fd, partial, keep_alive, start, end);
        }

        OPENSSL_cleanse(upstream_url, sizeof upstream_url);
        OPENSSL_cleanse(fallback_url, sizeof fallback_url);
        release_slot(slot);
        if (!cont) break;
    }

    free(req);
    close(fd);
    pthread_mutex_lock(&stream_lock);
    if (atomic_fetch_sub(&conn_count, 1) == 1)
        pthread_cond_broadcast(&stream_cond);
    pthread_mutex_unlock(&stream_lock);
    return NULL;
}

static int preferred_stream_port(void) {
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_STREAM_PORT");
    if (env && *env) {
        char *end = NULL;
        long p = strtol(env, &end, 10);
        if (end != env && !*end && p > 0 && p <= 65535) return (int)p;
    }
    return 0;
#else
    return (orbit.port > 0 && orbit.port < 65535) ? orbit.port + 1 : ORBIT_HTTP_PORT + 1;
#endif
}

static int bind_loopback_port(int port, int *out_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t len = sizeof addr;
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0 || !addr.sin_port) {
        close(fd);
        return -1;
    }
    *out_port = (int)ntohs(addr.sin_port);
    return fd;
}

static int open_loopback_listener(int *out_port) {
    int preferred = preferred_stream_port();
    if (preferred > 0) {
        int fd = bind_loopback_port(preferred, out_port);
        if (fd >= 0) return fd;
    }
    return bind_loopback_port(0, out_port);
}

static void recover_loopback_listener(void) {
    int new_port = 0;
    int new_fd = open_loopback_listener(&new_port);
    pthread_mutex_lock(&stream_lock);
    if (listen_fd >= 0) {
        close(listen_fd);
        listen_fd = -1;
    }
    if (new_fd >= 0 && !atomic_load(&server_stopping)) {
        listen_fd = new_fd;
        listen_port = new_port;
        orbit_trace("pkg-stream: listener recovered on port %d", new_port);
    } else {
        if (new_fd >= 0) close(new_fd);
        listen_port = 0;
    }
    pthread_mutex_unlock(&stream_lock);
}

static bool loopback_listener_ok(int fd, int port) {
    if (fd < 0 || port <= 0) return false;
    int listening = 0;
    socklen_t slen = sizeof listening;
    if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &slen) != 0 || !listening)
        return false;
    struct sockaddr_in a = {0};
    socklen_t alen = sizeof a;
    return getsockname(fd, (struct sockaddr *)&a, &alen) == 0 && a.sin_family == AF_INET &&
           a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && a.sin_port == htons((uint16_t)port);
}

static void *accept_loop(void *unused) {
    (void)unused;
    time_t next_check = 0;
    while (!atomic_load(&server_stopping)) {
        pthread_mutex_lock(&stream_lock);
        int lfd = listen_fd;
        int lport = listen_port;
        pthread_mutex_unlock(&stream_lock);
        if (lfd < 0) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 250000000};
            nanosleep(&ts, NULL);
            if (!atomic_load(&server_stopping)) recover_loopback_listener();
            next_check = 0;
            continue;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec >= next_check) {
            next_check = now.tv_sec + 2;
            if (!loopback_listener_ok(lfd, lport)) {
                recover_loopback_listener();
                struct timespec ts = {.tv_sec = 0, .tv_nsec = 250000000};
                nanosleep(&ts, NULL);
                next_check = 0;
                continue;
            }
        }
        struct pollfd pfd = {.fd = lfd, .events = POLLIN};
        int ready = poll(&pfd, 1, 250);
        if (ready == 0) continue;
        if (ready < 0) {
            if (errno == EINTR) continue;
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 250000000};
            nanosleep(&ts, NULL);
            if (!atomic_load(&server_stopping)) recover_loopback_listener();
            next_check = 0;
            continue;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            recover_loopback_listener();
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 250000000};
            nanosleep(&ts, NULL);
            next_check = 0;
            continue;
        }
        struct sockaddr_in peer = {0};
        socklen_t peer_len = sizeof peer;
        int cfd = accept(lfd, (struct sockaddr *)&peer, &peer_len);
        if (cfd < 0) {
            int err = errno;
            if (err == EBADF || err == EINVAL || err == ENOTSOCK) {
                recover_loopback_listener();
                struct timespec ts = {.tv_sec = 0, .tv_nsec = 250000000};
                nanosleep(&ts, NULL);
                next_check = 0;
            }
            continue;
        }
        /* Belt-and-suspenders: only accept local loopback connections. */
        if (peer.sin_family != AF_INET || ntohl(peer.sin_addr.s_addr) != INADDR_LOOPBACK) {
            close(cfd);
            continue;
        }
        unsigned active = atomic_fetch_add(&conn_count, 1);
        if (active >= PKG_STREAM_MAX_CONNS || atomic_load(&server_stopping)) {
            atomic_fetch_sub(&conn_count, 1);
            send_simple_response(cfd, 503, "Service Unavailable", NULL);
            close(cfd);
            continue;
        }
        pthread_t th;
        pthread_attr_t attr;
        if (pthread_attr_init(&attr) ||
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) ||
            pthread_attr_setstacksize(&attr, ORBIT_THREAD_STACK) ||
            pthread_create(&th, &attr, connection_worker, (void *)(intptr_t)cfd) != 0) {
            pthread_attr_destroy(&attr);
            atomic_fetch_sub(&conn_count, 1);
            close(cfd);
            continue;
        }
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

int pkg_stream_start(void) {
    pthread_mutex_lock(&stream_lock);
    if (server_started) {
        pthread_mutex_unlock(&stream_lock);
        return 0;
    }
    int port = 0;
    int fd = open_loopback_listener(&port);
    if (fd < 0) {
        pthread_mutex_unlock(&stream_lock);
        return -1;
    }
    listen_fd = fd;
    listen_port = port;
    atomic_store(&server_stopping, false);

    pthread_attr_t attr;
    if (pthread_attr_init(&attr) ||
        pthread_attr_setstacksize(&attr, ORBIT_THREAD_STACK) ||
        pthread_create(&accept_thread, &attr, accept_loop, NULL) != 0) {
        pthread_attr_destroy(&attr);
        close(listen_fd);
        listen_fd = -1;
        listen_port = 0;
        pthread_mutex_unlock(&stream_lock);
        return -1;
    }
    pthread_attr_destroy(&attr);
    server_started = true;
    pthread_mutex_unlock(&stream_lock);
    return 0;
}

void pkg_stream_stop(void) {
    pthread_mutex_lock(&stream_lock);
    if (!server_started) {
        pthread_mutex_unlock(&stream_lock);
        return;
    }
    atomic_store(&server_stopping, true);
    for (int i = 0; i < PKG_STREAM_SLOTS; i++)
        if (slots[i].used) atomic_store(&slots[i].cancelled, true);
    pthread_mutex_unlock(&stream_lock);

    pthread_join(accept_thread, NULL);

    /* Wait up to 5 seconds for detached connection threads to unwind. */
    pthread_mutex_lock(&stream_lock);
    struct timespec deadline = {.tv_sec = time(NULL) + 5, .tv_nsec = 0};
    while (atomic_load(&conn_count) > 0) {
        if (pthread_cond_timedwait(&stream_cond, &stream_lock, &deadline) == ETIMEDOUT)
            break;
    }
    if (listen_fd >= 0) {
        close(listen_fd);
        listen_fd = -1;
    }
    listen_port = 0;
    for (int i = 0; i < PKG_STREAM_SLOTS; i++) {
        OPENSSL_cleanse(slots[i].url, sizeof slots[i].url);
        OPENSSL_cleanse(slots[i].fallback_url, sizeof slots[i].fallback_url);
        OPENSSL_cleanse(slots[i].token, sizeof slots[i].token);
        slots[i].used = false;
    }
    server_started = false;
    pthread_mutex_unlock(&stream_lock);
}

int pkg_stream_port(void) {
    pthread_mutex_lock(&stream_lock);
    int p = server_started ? listen_port : 0;
    pthread_mutex_unlock(&stream_lock);
    return p;
}

int pkg_stream_register(const char *url, const char *fallback_url, const char *source,
                        int64_t size, unsigned connections,
                        const unsigned char *header, size_t header_len,
                        const char *existing_token,
                        char out_token[65],
                        char *local_url, size_t local_cap) {
    if (!url || !*url || size < PKG_STREAM_HEADER_BYTES || !local_url || !local_cap) return -1;
    if (!server_started && pkg_stream_start() != 0) return -1;

    pthread_mutex_lock(&stream_lock);
    if (!server_started || atomic_load(&server_stopping) || listen_port <= 0) {
        pthread_mutex_unlock(&stream_lock);
        return -1;
    }
    int chosen = -1;
    for (int i = 0; i < PKG_STREAM_SLOTS; i++) {
        if (!slots[i].used && atomic_load(&slots[i].active_conns) == 0) {
            chosen = i;
            break;
        }
    }
    if (chosen < 0) {
        pthread_mutex_unlock(&stream_lock);
        return -1;
    }
    unsigned max_c = connections ? connections : 1;
    if (max_c > PKG_STREAM_MAX_SEGMENTS) max_c = PKG_STREAM_MAX_SEGMENTS;
    if ((source && !strcmp(source, "1fichier")) || onefichier_url(url)) max_c = 1;
    char host[128] = "";
    link_host(url, host, sizeof host);
    unsigned start_c = host_rate_limit_cap(host, max_c);

    StreamSlot *s = &slots[chosen];
    s->used = true;
    if (existing_token && strlen(existing_token) == 64 &&
        strspn(existing_token, "0123456789abcdef") == 64) {
        copy_text(s->token, sizeof s->token, existing_token);
    } else {
        random_hex(s->token, 32);
    }
    if (out_token) copy_text(out_token, 65, s->token);
    copy_text(s->url, sizeof s->url, url);
    if (fallback_url && fallback_url[0] && strcmp(fallback_url, url))
        copy_text(s->fallback_url, sizeof s->fallback_url, fallback_url);
    else
        s->fallback_url[0] = 0;
    copy_text(s->source, sizeof s->source, source ? source : "link");
    s->size = size;
    s->max_connections = max_c;
    s->header_len = 0;
    if (header && header_len > 0) {
        size_t copy = header_len > PKG_STREAM_HEADER_BYTES ? PKG_STREAM_HEADER_BYTES : header_len;
        memcpy(s->header, header, copy);
        s->header_len = copy;
    }
    atomic_store(&s->cancelled, false);
    atomic_store(&s->active_conns, 0);
    atomic_store(&s->active_segments, start_c);
    atomic_store(&s->active_chunk_mib, 0);
    atomic_store(&s->active_ring_slots, 0);
    atomic_store(&s->rate_limit_hits, 0);
    atomic_store(&s->rate_limit_status, 0);
    atomic_store(&s->bytes_sent, 0);
    atomic_store(&s->bytes_received, 0);
    atomic_store(&s->last_http_status, 0);
    atomic_store(&s->last_curl_code, 0);
    snprintf(local_url, local_cap, "http://127.0.0.1:%d/pkg/%s.pkg", listen_port, s->token);
    pthread_mutex_unlock(&stream_lock);
    return chosen;
}

void pkg_stream_cancel(int slot) {
    if (slot < 0 || slot >= PKG_STREAM_SLOTS) return;
    pthread_mutex_lock(&stream_lock);
    if (slots[slot].used) atomic_store(&slots[slot].cancelled, true);
    pthread_mutex_unlock(&stream_lock);
}

void pkg_stream_unregister(int slot) {
    if (slot < 0 || slot >= PKG_STREAM_SLOTS) return;
    pthread_mutex_lock(&stream_lock);
    if (!slots[slot].used) {
        pthread_mutex_unlock(&stream_lock);
        return;
    }
    StreamSlot *s = &slots[slot];
    atomic_store(&s->cancelled, true);
    /* Wait briefly for any in-flight HTTP request thread to drop its reference. */
    struct timespec deadline = {.tv_sec = time(NULL) + 5, .tv_nsec = 0};
    while (atomic_load(&s->active_conns) > 0) {
        if (pthread_cond_timedwait(&stream_cond, &stream_lock, &deadline) == ETIMEDOUT)
            break;
    }
    OPENSSL_cleanse(s->url, sizeof s->url);
    OPENSSL_cleanse(s->fallback_url, sizeof s->fallback_url);
    OPENSSL_cleanse(s->token, sizeof s->token);
    s->header_len = 0;
    s->used = false;
    pthread_mutex_unlock(&stream_lock);
}

uint64_t pkg_stream_bytes_sent(int slot) {
    if (slot < 0 || slot >= PKG_STREAM_SLOTS) return 0;
    return atomic_load(&slots[slot].bytes_sent);
}

uint64_t pkg_stream_bytes_received(int slot) {
    if (slot < 0 || slot >= PKG_STREAM_SLOTS) return 0;
    return atomic_load(&slots[slot].bytes_received);
}

unsigned pkg_stream_active_connections(int slot) {
    if (slot < 0 || slot >= PKG_STREAM_SLOTS) return 0;
    return atomic_load(&slots[slot].active_segments);
}

void pkg_stream_last_error(int slot, long *http_status, int *curl_code) {
    if (http_status) *http_status = 0;
    if (curl_code) *curl_code = 0;
    if (slot < 0 || slot >= PKG_STREAM_SLOTS) return;
    if (http_status) *http_status = atomic_load(&slots[slot].last_http_status);
    if (curl_code) *curl_code = atomic_load(&slots[slot].last_curl_code);
}

void pkg_stream_telemetry(int slot, unsigned *chunk_mib, unsigned *ring_slots,
                          unsigned *rate_hits, long *rate_status) {
    if (chunk_mib) *chunk_mib = 0;
    if (ring_slots) *ring_slots = 0;
    if (rate_hits) *rate_hits = 0;
    if (rate_status) *rate_status = 0;
    if (slot < 0 || slot >= PKG_STREAM_SLOTS) return;
    if (chunk_mib) *chunk_mib = atomic_load(&slots[slot].active_chunk_mib);
    if (ring_slots) *ring_slots = atomic_load(&slots[slot].active_ring_slots);
    if (rate_hits) *rate_hits = atomic_load(&slots[slot].rate_limit_hits);
    if (rate_status) *rate_status = atomic_load(&slots[slot].rate_limit_status);
}
