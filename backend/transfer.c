#include "orbit.h"
#include "https.h"
#include "power.h"
#include "firmware.h"
#include "packages.h"
#include "pkg_stream.h"
#include "archive_account.h"
#include "viking_session.h"
#include "debrid.h"
#include "extract.h"
#include <openssl/crypto.h>
#include "provider_network.h"
#include "links.h"
#include "custom_sources.h"
#include "transfer_writer.h"
#include <curl/curl.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifdef ORBIT_BENCHMARK
#include "transfer_benchmark.h"
#endif
_Static_assert(sizeof(off_t) >= 8, "Orbit requires 64-bit file offsets");
#define PARALLEL_MIN_REMAINING (8LL * 1024 * 1024)
#define PARALLEL_SUBDIVIDE_MIN (64LL * 1024 * 1024)
#define PARALLEL_MIN_SEGMENT (8LL * 1024 * 1024)
#define PARALLEL_AUTO_MAX_SEGMENTS 32U

static int64_t parallel_min_remaining(void) {
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_PARALLEL_MIN");
    if (env && *env) {
        char *end = NULL;
        long long v = strtoll(env, &end, 10);
        if (end != env && !*end && v >= 65536LL) return (int64_t)v;
    }
#endif
    return PARALLEL_MIN_REMAINING;
}
typedef struct Transfer {
    Job *job;
    Release *release;
    int fd;
    long status;
    int64_t length, start, end, total, offset, written, limit;
    int64_t live[ORBIT_MAX_RANGES];
    TransferWriter *writer;
    unsigned char *window_buffer;
    unsigned connections; /* this download's share of the setting, before retries halve it */
    struct Transfer *owner;
    int segment;
    char etag[256], modified[128], type[128], error[256];
    time_t retry_at;
    bool accepted, probe, range_probe, unsupported_range;
    bool capture_probe;
    bool link_probe, link_answered; /* transfer_probe_link: stop at the file's headers. */
    atomic_bool *cancel_signal;
    CURL *handle;
    char disposition[512];
    double started;
    DownloadPolicy policy;
    DownloadHealth health;
    int64_t network_bytes;
    bool stalled;
    char *direct;    /* Owner only: where a piece was finally served from, for later pieces. */
    bool via_direct; /* This piece asked that saved address, not the provider's link. */
#ifdef ORBIT_BENCHMARK
    int64_t sample_span;
    double deadline;
    long socket_buffer, curl_buffer;
    int socket_before, socket_after, socket_error;
    cJSON *metrics;
    cJSON *speed_samples;
    double last_sample;
    int64_t enqueued;
#endif
} Transfer;
/* Orbit Zero's message for this case, with the console's button name. */
#define TORBOX_UNREACHABLE "TorBox's download server could not be reached. Try a different CDN in your TorBox settings, then select Retry download."
/* Fresh TorBox links asked for, the first included, before its server counts as unreachable. */
#define TORBOX_SERVER_TRIES 3
static bool torbox(const Transfer *t) { return !strcmp(t->job->delivery, "torbox"); }
static bool pasted_link(const Transfer *t) {
    return !torbox(t) && (!strcmp(t->release->source, "link") || !strcmp(t->release->source, "custom"));
}
static bool guarded(const Transfer *t) { return torbox(t) || pasted_link(t) || provider_browser_source(t->release->source); }
static bool address_allowed(const Transfer *t, const char *url) {
    /* A pasted link may lead to any https host; the socket guard still refuses
     * this console's own network on every connection. */
    return torbox(t) ? debrid_transfer_url_allowed(url) : pasted_link(t) ? link_url_allowed(url)
                                                                  : provider_transfer_url_allowed(url);
}
static double seconds(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static int64_t transfer_span(const Transfer *t) {
#ifdef ORBIT_BENCHMARK
    const Transfer *owner = t->owner ? t->owner : t;
    if (owner->sample_span) return owner->sample_span;
#endif
    return t->release->size;
}
static void header_value(char *out, size_t cap, const char *s, size_t n) {
    while (n && (*s == ' ' || *s == '\t')) {
        s++;
        n--;
    }
    while (n && (s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == ' '))
        n--;
    if (n >= cap)
        n = cap - 1;
    memcpy(out, s, n);
    out[n] = 0;
}
static bool strong_etag(const char *value) {
    size_t length = strlen(value);
    if (length < 2 || value[0] != '"' || value[length - 1] != '"') return false;
    for (size_t i = 1; i + 1 < length; i++)
        if ((unsigned char)value[i] < 33 || value[i] == '"' || (unsigned char)value[i] == 127) return false;
    return true;
}
/* Whether a Content-Disposition header names a file at all. */
static bool disposition_named(const char *header) {
    for (const char *p = strchr(header, ';'); p; p = strchr(p + 1, ';')) {
        const char *q = p + 1;
        while (*q == ' ' || *q == '\t') q++;
        if (!strncasecmp(q, "filename=", 9) || !strncasecmp(q, "filename*=", 10)) return true;
    }
    return false;
}
static bool disposition_matches(const char *header, const char *expected) {
    bool plain = false, extended = false, plain_match = false, extended_match = false;
    const char *p = strchr(header, ';');
    while (p && *p) {
        p++;
        while (*p == ' ' || *p == '\t') p++;
        bool star = !strncasecmp(p, "filename*=", 10);
        bool filename = star || !strncasecmp(p, "filename=", 9);
        if (!filename) { p = strchr(p, ';'); continue; }
        p += star ? 10 : 9;
        while (*p == ' ' || *p == '\t') p++;
        bool quoted = *p == '"';
        if (quoted) p++;
        char value[512]; size_t n = 0;
        while (*p && (quoted ? *p != '"' : *p != ';')) {
            if (quoted && *p == '\\') { p++; if (!*p) return false; }
            if (n + 1 >= sizeof value) return false;
            value[n++] = *p++;
        }
        if (quoted) {
            if (*p != '"') return false;
            p++;
            while (*p == ' ' || *p == '\t') p++;
            if (*p && *p != ';') return false;
        } else while (n && (value[n-1] == ' ' || value[n-1] == '\t')) n--;
        value[n] = 0;
        if (star) {
            if (extended || strncasecmp(value, "UTF-8'", 6)) return false;
            const char *encoded = strchr(value + 6, '\'');
            if (!encoded) return false;
            int length = 0;
            char *decoded = curl_easy_unescape(NULL, encoded + 1, 0, &length);
            extended = true;
            extended_match = decoded && length == (int)strlen(expected) &&
                             !memcmp(decoded, expected, (size_t)length);
            curl_free(decoded);
        } else {
            if (plain) return false;
            plain = true; plain_match = !strcmp(value, expected);
        }
        if (!*p) break;
    }
    return extended ? extended_match : plain && plain_match;
}
static bool controlled(Transfer *t) {
    /* These flags are atomic: a writer saving queue state must not block the
     * network callback on orbit.mutex. Capture probes still check source policy. */
    if (atomic_load(&orbit.stop) || atomic_load(&t->job->pause) || atomic_load(&t->job->cancel) ||
        (t->cancel_signal && atomic_load(t->cancel_signal))) return true;
    Transfer *owner = t->owner ? t->owner : t;
#ifdef ORBIT_BENCHMARK
    if (owner->deadline && seconds() >= owner->deadline) return true;
#endif
    if (transfer_writer_failed(owner->writer)) return true;
    if (t->capture_probe) {
        pthread_mutex_lock(&orbit.mutex);
        bool enabled = source_enabled_locked(t->release);
        pthread_mutex_unlock(&orbit.mutex);
        return !enabled;
    }
    return false;
}
/* Waits up to ms, returning true as soon as the download is paused, cancelled or stopped. */
static bool wait_controlled(Transfer *t, unsigned ms) {
    for (unsigned waited = 0; waited < ms; waited += 100) {
        if (controlled(t)) return true;
        struct timespec step = {.tv_sec = 0, .tv_nsec = 100000000L};
        nanosleep(&step, NULL);
    }
    return controlled(t);
}
static size_t headers(char *s, size_t a, size_t b, void *arg) {
    Transfer *t = arg;
    size_t n = a * b;
    if (n > 5 && !strncmp(s, "HTTP/", 5)) {
        char line[100];
        header_value(line, sizeof line, s, n);
        char *p = strchr(line, ' ');
        t->status = p ? strtol(p + 1, NULL, 10) : 0;
        t->length = t->start = t->end = t->total = -1;
        /* libcurl calls us for every response in a redirect chain. None of the
         * previous response's error or retry metadata describes the new one. */
        t->etag[0] = t->modified[0] = t->type[0] = t->error[0] = t->disposition[0] = 0;
        t->retry_at = 0;
        t->accepted = false;
    } else if (n > 15 && !strncasecmp(s, "Content-Length:", 15)) {
        t->length = strtoll(s + 15, NULL, 10);
    } else if (n > 14 && !strncasecmp(s, "Content-Range:", 14)) {
        long long x, y, z;
        if (sscanf(s + 14, " bytes %lld-%lld/%lld", &x, &y, &z) == 3) {
            t->start = x;
            t->end = y;
            t->total = z;
        }
    } else if (n > 5 && !strncasecmp(s, "ETag:", 5)) {
        header_value(t->etag, sizeof t->etag, s + 5, n - 5);
    } else if (n > 14 && !strncasecmp(s, "Last-Modified:", 14)) {
        header_value(t->modified, sizeof t->modified, s + 14, n - 14);
    } else if (n > 13 && !strncasecmp(s, "Content-Type:", 13)) {
        header_value(t->type, sizeof t->type, s + 13, n - 13);
        for (char *p = t->type; *p; p++) *p = (char)tolower((unsigned char)*p);
    } else if (n > 9 && !strncasecmp(s, "Location:", 9) &&
               guarded(t)) {
        char location[8193], *base = NULL, *resolved = NULL;
        if (n - 9 >= sizeof location) return 0;
        header_value(location, sizeof location, s + 9, n - 9);
        CURLU *url = curl_url();
        curl_easy_getinfo(t->handle, CURLINFO_EFFECTIVE_URL, &base);
        bool allowed = url && base && !curl_url_set(url, CURLUPART_URL, base, 0) &&
            !curl_url_set(url, CURLUPART_URL, location, 0) &&
            !curl_url_get(url, CURLUPART_URL, &resolved, 0) && address_allowed(t, resolved);
        if (!allowed) {
            /* For the kernel log: the refused host and scheme only. The rest of
             * a redirect address is usually a signed link (a credential). */
            char *host = NULL, *scheme = NULL;
            if (url) { curl_url_get(url, CURLUPART_HOST, &host, 0); curl_url_get(url, CURLUPART_SCHEME, &scheme, 0); }
            orbit_trace("redirect refused: %s://%.120s", scheme ? scheme : "?", host ? host : "?");
            curl_free(host); curl_free(scheme);
        }
        curl_free(resolved); curl_url_cleanup(url);
        if (!allowed) {
            copy_text(t->error, sizeof t->error, "Provider redirected to an unsupported download host.");
            return 0;
        }
    } else if (n > 20 && !strncasecmp(s, "Content-Disposition:", 20)) {
        header_value(t->disposition, sizeof t->disposition, s + 20, n - 20);
    } else if (n > 12 && !strncasecmp(s, "Retry-After:", 12)) {
        char v[100];
        header_value(v, sizeof v, s + 12, n - 12);
        char *end = NULL;
        long long wait = strtoll(v, &end, 10);
        time_t now = time(NULL);
        t->retry_at = (end && !*end && wait >= 0 && wait < 31536000) ? now + (time_t)wait
                                                                     : curl_getdate(v, NULL);
    } else if ((n == 2 && s[0] == '\r') || (n == 1 && s[0] == '\n')) {
        /* A link check needs only the final answer's headers, never the file. */
        if (t->link_probe && !(t->status >= 100 && t->status < 200) &&
            !(t->status >= 300 && t->status < 400)) {
            t->link_answered = true;
            return 0;
        }
        /* Redirects commonly have an HTML body. Validate the file response,
         * after libcurl follows Location, rather than rejecting that page. */
        if (t->probe || (t->status >= 100 && t->status < 200) ||
            (t->status >= 300 && t->status < 400))
            return n;
        if (t->status == 429 || t->status == 500 || t->status == 502 ||
            t->status == 503 || t->status == 504) {
            copy_text(t->error, sizeof t->error, "The download provider is temporarily unavailable.");
            return 0;
        }
        if (!t->capture_probe && guarded(t) && (t->status == 401 || t->status == 403 || t->status == 404 || t->status == 410)) {
            if (pasted_link(t))
                copy_text(t->error, sizeof t->error, "The link stopped working. It may have expired: "
                          "choose Replace link and paste a fresh one. Your partial file is kept.");
            else copy_text(t->error, sizeof t->error, torbox(t)
                ? "TorBox rejected the download link. Resume to request a fresh link. Your partial file is kept."
                : "The saved download link was rejected. Choose Refresh download link to verify with the provider again. Your partial file is kept.");
            return 0;
        }
        if (t->capture_probe && t->status != 200 && t->status != 206) {
            snprintf(t->error, sizeof t->error, "Provider rejected file verification (HTTP %ld). Open its download page again.", t->status);
            return 0;
        }
        if (t->status == 200 && t->offset == 0 && t->limit == t->release->size &&
            t->length == t->release->size && !t->owner)
            t->accepted = true;
        if (t->status == 206 && t->start == t->offset && t->total == t->release->size &&
            t->end == t->limit - 1 && t->length == t->limit - t->offset)
            t->accepted = true;
        if ((t->accepted || (t->range_probe && t->status == 200)) &&
            ((t->job->etag[0] && strcmp(t->job->etag, t->etag)) ||
             (!t->job->etag[0] && t->job->modified[0] && strcmp(t->job->modified, t->modified)))) {
            t->accepted = false;
            copy_text(t->error, sizeof t->error,
                      "Source changed during the request. Partial file preserved.");
        }
        if (strcmp(t->release->id, "orbit-network-check") &&
            (strstr(t->type, "text/") || strstr(t->type, "json") || strstr(t->type, "xml"))) {
            t->accepted = false;
            copy_text(t->error, sizeof t->error,
                      "Provider returned a page instead of a downloadable file.");
        }
        bool generated_provider = !strcmp(t->release->source, "akirabox") ||
                                  !strcmp(t->release->source, "datanodes") || !strcmp(t->release->source, "1fichier");
        bool named = t->disposition[0] && disposition_named(t->disposition);
        if ((t->capture_probe && generated_provider && t->accepted && !named)) {
            t->accepted = false;
            copy_text(t->error, sizeof t->error, "Provider did not identify the selected filename.");
        }
        /* Vikingfile's signed file routes answer with a bare "attachment": the
         * exact filename is in the route itself, already checked. A name that
         * is given must still match. */
        bool viking_route = t->capture_probe && !torbox(t) && !strcmp(t->release->source, "vikingfile");
        if ((t->capture_probe || torbox(t)) && t->accepted && t->disposition[0] && (named || !viking_route)) {
            if (!disposition_matches(t->disposition, t->release->filename)) {
                t->accepted = false;
                copy_text(t->error, sizeof t->error, "Provider returned a different filename.");
            }
        }
        if (t->range_probe && t->status == 200 && t->length == t->release->size && !t->error[0]) {
            /* Abort at headers; do not consume a full file for a one-byte probe. */
            t->unsupported_range = true;
            return 0;
        }
    }
    return n;
}
static size_t body(char *data, size_t a, size_t b, void *arg) {
    Transfer *t = arg;
    size_t n = a * b;
    if (t->status >= 300 && t->status < 400)
        return n;
    if (!t->accepted) {
        if (!t->error[0])
            copy_text(t->error, sizeof t->error,
                      "Invalid HTTP range or file size. Partial file preserved.");
        return 0;
    }
    if (controlled(t))
        return 0;
    if (t->offset + t->written + (int64_t)n > t->limit) {
        copy_text(t->error, sizeof t->error, "Provider sent more bytes than expected.");
        return 0;
    }
    if (t->range_probe) {
        t->written += (int64_t)n;
        return n;
    }
    /* USB ranges stay in a bounded memory window until the entire response
     * validates. Only adjacent, verified bytes are handed to the disk writer. */
    Transfer *owner = t->owner ? t->owner : t;
    owner->network_bytes += (int64_t)n;
    if (t->window_buffer) {
        memcpy(t->window_buffer + t->written, data, n);
        t->written += (int64_t)n;
        return n;
    }
    if (owner->error[0])
        return 0;
    double before_write = seconds();
    if (transfer_writer_enqueue(owner->writer, (unsigned)t->segment, data, n)) return 0;
    if (seconds() - before_write > 0.25)
        owner->health = (DownloadHealth){seconds(), owner->network_bytes};
    t->written += (int64_t)n;
    unsigned count = t->job->range_count;
    owner->live[t->segment] = t->offset + t->written -
                             range_boundary(transfer_span(t), count, (unsigned)t->segment);
#ifdef ORBIT_BENCHMARK
    owner->enqueued += (int64_t)n;
    if (owner->speed_samples && seconds() - owner->last_sample >= 1) {
        owner->last_sample = seconds();
        cJSON *sample = cJSON_CreateObject();
        cJSON_AddNumberToObject(sample, "seconds", owner->last_sample - owner->started);
        cJSON_AddNumberToObject(sample, "bytes", (double)owner->enqueued);
        cJSON_AddItemToArray(owner->speed_samples, sample);
    }
#endif
    return n;
}
static int progress(void *arg, curl_off_t dt, curl_off_t dn, curl_off_t ut, curl_off_t un) {
    (void)dt;
    (void)dn;
    (void)ut;
    (void)un;
    Transfer *t = arg, *owner = t->owner ? t->owner : t;
    if (controlled(t)) return 1;
    if (!owner->probe && owner->network_bytes < transfer_span(owner) - owner->offset &&
        owner->policy.timeout && download_stalled(&owner->health, seconds(), owner->network_bytes, &owner->policy)) {
        owner->stalled = true;
        copy_text(owner->error, sizeof owner->error, "Download stayed below the minimum speed. Partial file preserved.");
        return 1;
    }
    return owner->stalled ? 1 : 0;
}
static int before_request(void *arg, char *remote, char *local, int remote_port, int local_port) {
    (void)remote; (void)local; (void)remote_port; (void)local_port;
    Transfer *t = arg;
    char *url = NULL;
    curl_easy_getinfo(t->handle, CURLINFO_EFFECTIVE_URL, &url);
    if (controlled(t)) return CURL_PREREQFUNC_ABORT;
    if (address_allowed(t, url)) return CURL_PREREQFUNC_OK;
    copy_text(t->error, sizeof t->error, "Provider returned an unsupported download address.");
    return CURL_PREREQFUNC_ABORT;
}
#if defined(ORBIT_BENCHMARK) || !defined(ORBIT_DESKTOP)
static int configure_receive_buffer(curl_socket_t fd, long requested, int *before, int *after) {
    int original=0, actual=0, error=0;
    socklen_t length=sizeof original;
    if (getsockopt(fd,SOL_SOCKET,SO_RCVBUF,&original,&length)) error=errno;
    /* Never reduce a larger system buffer or fail a transfer if tuning is denied. */
    if (!error && requested>original) {
        int desired=(int)requested;
        if (setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&desired,sizeof desired)) error=errno;
    }
    length=sizeof actual;
    if (getsockopt(fd,SOL_SOCKET,SO_RCVBUF,&actual,&length) && !error) error=errno;
    if(before) *before=original;
    if(after) *after=actual;
    return error;
}
static int transfer_socket(void *arg, curl_socket_t fd, curlsocktype purpose) {
    (void)purpose;
#ifdef ORBIT_BENCHMARK
    Transfer *t = arg, *owner = t->owner ? t->owner : t;
    t->socket_error=configure_receive_buffer(fd,owner->socket_buffer,&t->socket_before,&t->socket_after);
#else
    (void)arg;
    /* Console measurements: 64 KiB defaults restrict high-latency throughput.
     * This console accepts a 1 MiB request as 512 KiB; the OS owns its cap. */
    (void)configure_receive_buffer(fd,1024*1024,NULL,NULL);
#endif
    return CURL_SOCKOPT_OK;
}
#endif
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
static double transfer_416_cooldown_secs(void) {
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_416_COOLDOWN_MS");
    if (env && *env) {
        char *end = NULL;
        unsigned long long v = strtoull(env, &end, 10);
        if (end != env && !*end && v >= 50ULL && v <= 15000ULL)
            return (double)v / 1000.0;
    }
#endif
    return 6.0;
}
static CURL *request(Transfer *t) {
    CURL *c = curl_easy_init();
    if (!c)
        return NULL;
    t->handle = c;
    /* Once a piece has been redirected, later pieces ask the storage server
     * directly instead of hitting the provider's link for every piece. */
    const Transfer *o = t->owner ? t->owner : t;
    t->via_direct = o->direct && o->direct[0];
    const char *url = t->via_direct ? o->direct : t->release->url;
    curl_easy_setopt(c, CURLOPT_URL, url);
    https_use_orbit_ca(c);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
#ifdef ORBIT_TEST
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#endif
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(c, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_LIMIT, 1024L);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_TIME, (t->owner || !t->probe) ? 0L : 60L);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "OrbitStore/" ORBIT_VERSION);
    /* AkiraBox's file servers require the referring file-page origin. Keep
     * this identical for the one-byte check, every range and resumed requests.
     * Only the public origin is sent, never a signed URL or browser cookies. */
    if (!torbox(t) && (!strcmp(t->release->source, "akirabox") ||
                       (pasted_link(t) && akirabox_url(url))))
        curl_easy_setopt(c, CURLOPT_REFERER, "https://akirabox.to/");
    /* Login-only Archive.org files need its session. The cookies are scoped to
     * archive.org over HTTPS, so no redirect elsewhere can carry them. */
    if (!torbox(t) && !strcmp(t->release->source, "archive"))
        archive_account_apply(c);
    if (!torbox(t) && !strcmp(t->release->source, "vikingfile")) {
        curl_easy_setopt(c, CURLOPT_USERAGENT, "Mozilla/5.0 OrbitStore/" ORBIT_VERSION);
        curl_easy_setopt(c, CURLOPT_REFERER, "https://vikingfile.com/");
        if (!viking_apply_download(c, t->release)) {
            copy_text(t->error, sizeof t->error, "Vikingfile sign-in is unavailable. Sign in again and refresh the download link.");
            curl_easy_cleanup(c); t->handle = NULL; return NULL;
        }
    }
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, headers);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, t);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, body);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, t);
    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, progress);
    curl_easy_setopt(c, CURLOPT_XFERINFODATA, t);
#if defined(ORBIT_BENCHMARK) || !defined(ORBIT_DESKTOP)
    curl_easy_setopt(c, CURLOPT_SOCKOPTFUNCTION, transfer_socket);
    curl_easy_setopt(c, CURLOPT_SOCKOPTDATA, t);
#endif
#ifdef ORBIT_BENCHMARK
    Transfer *owner = t->owner ? t->owner : t;
    if (owner->curl_buffer) curl_easy_setopt(c, CURLOPT_BUFFERSIZE, owner->curl_buffer);
    if (owner->deadline) {
        long left = (long)((owner->deadline - seconds()) * 1000);
        curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, left > 0 ? left : 1L);
    }
#endif
    if (guarded(t)) {
        curl_easy_setopt(c, CURLOPT_PROXY, "");
        curl_easy_setopt(c, CURLOPT_OPENSOCKETFUNCTION, provider_open_socket);
        curl_easy_setopt(c, CURLOPT_PREREQFUNCTION, before_request);
        curl_easy_setopt(c, CURLOPT_PREREQDATA, t);
    }
    return c;
}
static void set_range(CURL *c, int64_t offset, int64_t limit, struct curl_slist *conditions) {
    char range[64];
    snprintf(range, sizeof range, "%lld-%lld", (long long)offset, (long long)(limit - 1));
    curl_easy_setopt(c, CURLOPT_RANGE, range);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, conditions);
}
/* The server refused or never took the connection, so no HTTP answer arrived. */
static bool no_answer(CURLcode rc) {
    return rc == CURLE_COULDNT_CONNECT || rc == CURLE_COULDNT_RESOLVE_HOST || rc == CURLE_OPERATION_TIMEDOUT ||
           rc == CURLE_SSL_CONNECT_ERROR || rc == CURLE_SEND_ERROR || rc == CURLE_RECV_ERROR ||
           rc == CURLE_GOT_NOTHING;
}
/* One bounded GET verifies actual range support, not an optional HEAD hint.
 * A valid full-file 200 means use the existing single-connection path.
 * 1 = ranges, 0 = no ranges, -1 = failed, -2 = the server never answered. */
static int range_support(Transfer *owner, struct curl_slist *conditions, CURLcode *result) {
    bool try_direct = owner->direct && owner->direct[0];
    for (int attempt = 0; attempt < 2; attempt++) {
        Transfer probe = {
            .job = owner->job, .release = owner->release, .fd = -1, .limit = 1, .range_probe = true,
            .capture_probe = owner->capture_probe, .cancel_signal = owner->cancel_signal,
            .direct = (attempt == 0 && try_direct) ? owner->direct : NULL};
        CURL *c = request(&probe);
        if (!c) {
            copy_text(owner->error, sizeof owner->error, "Could not initialize range check.");
            return -1;
        }
        set_range(c, 0, 1, conditions);
        curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
        *result = curl_easy_perform(c);
        if (probe.unsupported_range) {
            if (owner->probe && guarded(owner)) {
                owner->status = probe.status;
                owner->length = probe.length;
                copy_text(owner->etag, sizeof owner->etag, probe.etag);
                copy_text(owner->modified, sizeof owner->modified, probe.modified);
            }
            curl_easy_cleanup(c);
            *result = CURLE_OK;
            return 0;
        }
        if (*result == CURLE_OK && probe.accepted && probe.written == 1) {
            if (!probe.via_direct && owner->job) {
                char *eff = NULL;
                if (curl_easy_getinfo(c, CURLINFO_EFFECTIVE_URL, &eff) == CURLE_OK && eff &&
                    strcmp(eff, owner->release->url) && strlen(eff) < 8192 &&
                    (!guarded(owner) || address_allowed(owner, eff))) {
                    if (!owner->direct) owner->direct = malloc(8192);
                    if (owner->direct) copy_text(owner->direct, 8192, eff);
                    if (strlen(eff) < sizeof owner->job->resolved_url) {
                        pthread_mutex_lock(&orbit.mutex);
                        copy_text(owner->job->resolved_url, sizeof owner->job->resolved_url, eff);
                        pthread_mutex_unlock(&orbit.mutex);
                    }
                }
            }
            if (owner->probe && guarded(owner)) {
                owner->status = probe.status;
                owner->length = probe.total;
                copy_text(owner->etag, sizeof owner->etag, probe.etag);
                copy_text(owner->modified, sizeof owner->modified, probe.modified);
            }
            curl_easy_cleanup(c);
            return 1;
        }
        curl_easy_cleanup(c);
        if (attempt == 0 && try_direct && !controlled(owner) &&
            (probe.status == 401 || probe.status == 403 || probe.status == 410)) {
            owner->direct[0] = 0;
            if (owner->job) {
                pthread_mutex_lock(&orbit.mutex);
                OPENSSL_cleanse(owner->job->resolved_url, sizeof owner->job->resolved_url);
                pthread_mutex_unlock(&orbit.mutex);
            }
            continue;
        }
        owner->status = probe.status;
        owner->retry_at = probe.retry_at;
        if (probe.error[0])
            copy_text(owner->error, sizeof owner->error, probe.error);
        else
            snprintf(owner->error, sizeof owner->error, "Range check failed (HTTP %ld, %s).",
                     probe.status, curl_easy_strerror(*result));
        return !probe.error[0] && !probe.status && no_answer(*result) ? -2 : -1;
    }
    return -1;
}
static int probe_file_headers(Release *release, atomic_bool *cancel, bool capture_probe, LinkProbe *out, char *error, size_t cap) {
    memset(out, 0, sizeof *out);
    if (!capture_probe && !link_url_allowed(release->url)) {
        copy_text(error, cap, "Paste a download link that starts with https://."); return -1;
    }
    Job job = {.release = *release};
    Transfer t = {.job = &job, .release = release, .fd = -1, .limit = 1, .probe = true,
                  .link_probe = true, .capture_probe = capture_probe, .cancel_signal = cancel};
    CURL *c = request(&t);
    if (!c) { copy_text(error, cap, "Could not start the link check."); return -1; }
    set_range(c, 0, 1, NULL);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
    CURLcode rc = curl_easy_perform(c);
    char *final = NULL;
    if (curl_easy_getinfo(c, CURLINFO_EFFECTIVE_URL, &final) == CURLE_OK && final && strlen(final) < sizeof out->final_url)
        copy_text(out->final_url, sizeof out->final_url, final);
    curl_easy_cleanup(c);
    if (!t.link_answered) {
        if (t.error[0]) copy_text(error, cap, t.error);
        else if (cancel && atomic_load(cancel)) copy_text(error, cap, "Orbit is stopping. Nothing was added to Downloads.");
        else snprintf(error, cap, "Orbit couldn't reach this link (%s).", curl_easy_strerror(rc));
        return -1;
    }
    if (t.status == 401 || t.status == 403 || t.status == 404 || t.status == 410) {
        copy_text(error, cap, capture_probe
            ? "The provider link expired or was refused. Open the download page again."
            : "The server refused this link. Check that it's a direct download link that hasn't expired.");
        return -1;
    }
    if (t.status == 429 || t.status >= 500) {
        copy_text(error, cap, "The server is busy. Try again shortly."); return -1;
    }
    if (t.status != 200 && t.status != 206) {
        snprintf(error, cap, "The server answered HTTP %ld instead of a file.", t.status); return -1;
    }
    if (strstr(t.type, "text/") || strstr(t.type, "json") || strstr(t.type, "xml")) {
        copy_text(error, cap, capture_probe
            ? "Provider returned a page instead of a downloadable file."
            : "This link opens a web page, not a file. Copy the file's direct download link instead.");
        return -1;
    }
    /* 206 names the whole file; a server that ignores ranges sends all of it with 200. */
    int64_t size = t.status == 206 && t.start == 0 ? t.total : t.status == 200 ? t.length : -1;
    if (size < 1 || size > 9007199254740991LL) {
        copy_text(error, cap, "The server didn't say how big the file is, so Orbit can't download it.");
        return -1;
    }
    out->size = size;
    if (strong_etag(t.etag)) copy_text(out->etag, sizeof out->etag, t.etag);
    if (t.modified[0] && curl_getdate(t.modified, NULL) >= 0) copy_text(out->modified, sizeof out->modified, t.modified);
    copy_text(out->disposition, sizeof out->disposition, t.disposition);
    return 0;
}
int transfer_validate_capture(Release *release, atomic_bool *cancel, char *etag,
                              char *modified, char *error, size_t cap) {
    if (!provider_capture_url(release, release->url)) {
        copy_text(error, cap, "Captured link does not match this download option."); return -1;
    }
    if (custom_sources_is_id(release->id) && (release->size <= 0 || !release->filename[0])) {
        LinkProbe discovered;
        if (probe_file_headers(release, cancel, true, &discovered, error, cap)) return -1;
        if (release->size <= 0) release->size = discovered.size;
        if (!release->filename[0]) {
            link_filename(discovered.disposition, discovered.final_url, release->url,
                          release->filename, sizeof release->filename);
            if (!release->filename[0]) copy_text(release->filename, sizeof release->filename, "download.pkg");
            link_kind(release);
        }
    }
    Job job = {.release = *release};
    Transfer owner = {.job = &job, .release = release, .fd = -1, .probe = true,
                      .capture_probe = true, .cancel_signal = cancel};
    CURLcode rc = CURLE_OK;
    if (range_support(&owner, NULL, &rc) != 1) {
        copy_text(error, cap, owner.error[0] ? owner.error : "Provider did not return the expected file byte.");
        return -1;
    }
    bool strong = strong_etag(owner.etag);
    if (!strong && (!owner.modified[0] || curl_getdate(owner.modified, NULL) < 0)) {
        copy_text(error, cap, "The provider did not supply a stable file identity. Nothing was queued.");
        return -1;
    }
    copy_text(etag, 256, strong ? owner.etag : "");
    copy_text(modified, 128, owner.modified);
    return 0;
}
int transfer_probe_link(Release *release, atomic_bool *cancel, LinkProbe *out, char *error, size_t cap) {
    return probe_file_headers(release, cancel, false, out, error, cap);
}
/* Shared validation/cancellation for full-file ranges and bounded USB windows. */
/* The address a piece was finally served from, kept for later pieces when it
 * isn't the provider's link and passes the same host checks. Memory only: a
 * resumed download asks the link again. */
static void remember_storage(Transfer *owner, CURL *handle) {
    char *url = NULL;
    if (curl_easy_getinfo(handle, CURLINFO_EFFECTIVE_URL, &url) != CURLE_OK || !url ||
        !strcmp(url, owner->release->url) || strlen(url) >= 8192 ||
        (guarded(owner) && !address_allowed(owner, url))) return;
    if (!owner->direct && !(owner->direct = malloc(8192))) return;
    copy_text(owner->direct, 8192, url);
}
static void forget_storage(Transfer *owner) {
    if (!owner->direct) return;
    OPENSSL_cleanse(owner->direct, 8192);
    free(owner->direct);
    owner->direct = NULL;
}
static CURLcode run_ranges(Transfer *owner, struct curl_slist *conditions) {
    /* Dynamic segment pool on one network worker: up to `connections` segments
     * stay in flight simultaneously and any finished segment immediately pulls
     * the next pending segment so fast connections never sit idle behind slow ones. */
    CURLM *multi = curl_multi_init();
    unsigned count = owner->job->range_count;
    CURL *handles[ORBIT_MAX_RANGES] = {0};
    bool added[ORBIT_MAX_RANGES] = {false};
    bool done[ORBIT_MAX_RANGES] = {false};
    double again[ORBIT_MAX_RANGES] = {0};
    unsigned attempts[ORBIT_MAX_RANGES] = {0};
    unsigned rate_416_retries[ORBIT_MAX_RANGES] = {0};
    Transfer parts[ORBIT_MAX_RANGES] = {0};
    CURLcode result = CURLE_OK;
    if (!multi) {
        copy_text(owner->error, sizeof owner->error, "Could not initialize parallel transfer.");
        return CURLE_FAILED_INIT;
    }
    unsigned active_conns = owner->job->transfer_connections ? owner->job->transfer_connections : 1;
    unsigned safe_ceiling = active_conns;
    unsigned limit_hits[ORBIT_MAX_RANGES + 1] = {0};
    unsigned clean_done = 0;
    double last_limit_s = 0.0;
    double cooldown_until = 0.0;
    curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_conns);
    curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_conns);
    curl_multi_setopt(multi, CURLMOPT_PIPELINING, 0L);
    for (unsigned i = 0; i < count; i++) {
        int64_t base = range_boundary(transfer_span(owner), count, i);
        int64_t limit = range_boundary(transfer_span(owner), count, i + 1);
        attempts[i] = owner->job->attempts;
        parts[i] = (Transfer){.job = owner->job,
                              .release = owner->release,
                              .fd = owner->fd,
                              .owner = owner,
                              .segment = i,
                              .offset = base + owner->live[i],
                              .limit = limit};
        if (parts[i].offset == limit) {
            done[i] = true;
            continue;
        }
        handles[i] = request(&parts[i]);
        if (!handles[i]) {
            result = CURLE_FAILED_INIT;
            goto cleanup;
        }
        set_range(handles[i], parts[i].offset, limit, conditions);
    }

    unsigned in_flight = 0;
    for (;;) {
        if (controlled(owner) || owner->error[0]) {
            result = CURLE_ABORTED_BY_CALLBACK;
            break;
        }

        /* Launch pending or due-for-retry segments up to `active_conns`. */
        bool waiting = false;
        double now_s = seconds();
        bool in_cooldown = now_s < cooldown_until;
        if (in_cooldown) waiting = true;
        for (unsigned i = 0; i < count; i++) {
            if (done[i] || added[i] || !handles[i]) continue;
            if (in_cooldown) continue;
            if (again[i] > 0.0) {
                waiting = true;
                if (now_s < again[i] || in_flight >= active_conns) continue;
                Transfer *part = &parts[i];
                part->offset += part->written;
                part->written = 0;
                part->accepted = false;
                part->status = 0;
                part->error[0] = 0;
                set_range(handles[i], part->offset, part->limit, conditions);
                if (curl_multi_add_handle(multi, handles[i]) != CURLM_OK) {
                    result = CURLE_FAILED_INIT;
                    goto cleanup;
                }
                added[i] = true;
                again[i] = 0.0;
                in_flight++;
            } else if (in_flight < active_conns) {
                if (curl_multi_add_handle(multi, handles[i]) != CURLM_OK) {
                    result = CURLE_FAILED_INIT;
                    goto cleanup;
                }
                added[i] = true;
                in_flight++;
            }
        }

        int running = 0;
        if (in_flight > 0) {
            CURLMcode mrc = curl_multi_perform(multi, &running);
            if (mrc != CURLM_OK) {
                result = CURLE_FAILED_INIT;
                break;
            }
            int remaining = 0;
            CURLMsg *message = NULL;
            bool dispatched_next = false;
            while ((message = curl_multi_info_read(multi, &remaining))) {
                if (message->msg != CURLMSG_DONE) continue;
                for (unsigned i = 0; i < count; i++) {
                    if (message->easy_handle != handles[i]) continue;
                    Transfer *part = &parts[i];
                    if (added[i]) {
                        curl_multi_remove_handle(multi, handles[i]);
                        added[i] = false;
                        if (in_flight > 0) in_flight--;
                    }
                    if (message->data.result != CURLE_OK || !part->accepted ||
                        part->offset + part->written != part->limit) {
                        if (part->via_direct && !controlled(owner)) {
                            owner->direct[0] = 0;
                            pthread_mutex_lock(&orbit.mutex);
                            OPENSSL_cleanse(owner->job->resolved_url, sizeof owner->job->resolved_url);
                            pthread_mutex_unlock(&orbit.mutex);
                            part->via_direct = false;
                            curl_easy_setopt(handles[i], CURLOPT_URL, part->release->url);
                            again[i] = seconds();
                            waiting = true;
                            continue;
                        }
                        bool short_read = part->accepted && part->status == 206 && !part->error[0] &&
                            part->offset + part->written < part->limit &&
                            (message->data.result == CURLE_OK ||
                             message->data.result == CURLE_PARTIAL_FILE ||
                             message->data.result == CURLE_RECV_ERROR);
                        pthread_mutex_lock(&orbit.mutex);
                        bool retry = short_read && attempts[i] < orbit.download_policy.retries &&
                            orbit.download_policy.delay <= 30;
                        if (retry) {
                            attempts[i]++;
                            if (owner->job->attempts < attempts[i]) owner->job->attempts = attempts[i];
                            again[i] = seconds() + (double)orbit.download_policy.delay;
                            state_save_locked();
                        }
                        pthread_mutex_unlock(&orbit.mutex);
                        if (retry) { waiting = true; continue; }
                        bool spurious_416 = part->status == 416 && !controlled(owner) &&
                                            part->offset < part->release->size &&
                                            part->limit <= part->release->size;
                        if (spurious_416) {
                            if (part->written > 0) rate_416_retries[i] = 0;
                            if (rate_416_retries[i] < 6U) {
                                double now_s = seconds();
                                if (now_s >= cooldown_until) {
                                    cooldown_until = now_s + transfer_416_cooldown_secs();
                                    clean_done = 0;
                                    last_limit_s = now_s;
                                    if (active_conns <= ORBIT_MAX_RANGES)
                                        limit_hits[active_conns]++;
                                    if (active_conns > 2 && active_conns <= ORBIT_MAX_RANGES &&
                                        limit_hits[active_conns] >= 2 && active_conns - 1 < safe_ceiling)
                                        safe_ceiling = active_conns - 1;
                                    if (active_conns > 2 || (active_conns == 2 && limit_hits[2] >= 2)) {
                                        active_conns = step_down_conns(active_conns);
                                        if (active_conns >= 2 || limit_hits[2] >= 2) {
                                            char host[128] = "";
                                            link_host(owner->direct && owner->direct[0] ? owner->direct : owner->release->url, host, sizeof host);
                                            host_rate_limit_record(host, active_conns);
                                        }
                                        curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_conns);
                                        curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_conns);
                                        pthread_mutex_lock(&orbit.mutex);
                                        owner->job->transfer_connections = active_conns;
                                        pthread_cond_broadcast(&orbit.changed);
                                        pthread_mutex_unlock(&orbit.mutex);
                                    }
                                }
                                rate_416_retries[i]++;
                                again[i] = cooldown_until;
                                waiting = true;
                                continue;
                            }
                        }
                        if (part->retry_at > owner->retry_at)
                            owner->retry_at = part->retry_at;
                        if (result != CURLE_OK && part->status != 429 && part->status != 503)
                            continue;
                        if (part->status == 416)
                            result = CURLE_RANGE_ERROR;
                        else
                            result = message->data.result == CURLE_OK
                                         ? (part->accepted ? CURLE_PARTIAL_FILE : CURLE_RANGE_ERROR)
                                         : message->data.result;
                        owner->status = part->status;
                        if (!owner->error[0]) {
                            if (part->error[0])
                                copy_text(owner->error, sizeof owner->error, part->error);
                            else
                                snprintf(owner->error, sizeof owner->error,
                                         "Transfer failed (HTTP %ld, %s).", part->status,
                                         curl_easy_strerror(result));
                        }
                    } else {
                        done[i] = true;
                        if (!part->via_direct) remember_storage(owner, handles[i]);
                        clean_done++;
                        double up_s = seconds();
                        if (active_conns < safe_ceiling && clean_done >= 1U &&
                            (last_limit_s == 0.0 || up_s - last_limit_s >= 30.0)) {
                            active_conns++;
                            clean_done = 0;
                            last_limit_s = up_s;
                            if (active_conns == 2) limit_hits[2] = 0;
                            else if (active_conns <= ORBIT_MAX_RANGES && limit_hits[active_conns] > 0)
                                limit_hits[active_conns]--;
                            char host[128] = "";
                            link_host(owner->direct && owner->direct[0] ? owner->direct : owner->release->url, host, sizeof host);
                            host_rate_limit_success(host, active_conns);
                            curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_conns);
                            curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_conns);
                            pthread_mutex_lock(&orbit.mutex);
                            owner->job->transfer_connections = active_conns;
                            pthread_cond_broadcast(&orbit.changed);
                            pthread_mutex_unlock(&orbit.mutex);
                        }
                        dispatched_next = true;
                    }
                }
            }
            if (result != CURLE_OK) break;
            if (dispatched_next) continue;
        }

        bool any_left = false;
        for (unsigned i = 0; i < count; i++)
            if (!done[i]) { any_left = true; break; }
        if (!any_left) break;
        if (!in_flight && waiting) owner->health = (DownloadHealth){seconds(), owner->network_bytes};
        if (curl_multi_poll(multi, NULL, 0, 200, NULL) != CURLM_OK) {
            result = CURLE_FAILED_INIT;
            break;
        }
    }
cleanup:
    for (unsigned i = 0; i < count; i++) {
#ifdef ORBIT_BENCHMARK
        if (handles[i] && owner->metrics) {
            cJSON *m = cJSON_CreateObject();
            cJSON_AddItemToArray(owner->metrics, m);
            cJSON_AddNumberToObject(m, "range", i);
            cJSON_AddNumberToObject(m, "bytes", (double)parts[i].written);
            cJSON_AddNumberToObject(m, "httpStatus", parts[i].status);
            cJSON_AddBoolToObject(m, "validated", parts[i].accepted);
            cJSON_AddNumberToObject(m, "socketBufferBefore", parts[i].socket_before);
            cJSON_AddNumberToObject(m, "socketBufferAfter", parts[i].socket_after);
            cJSON_AddNumberToObject(m, "socketOptionError", parts[i].socket_error);
            double value = 0;
            curl_easy_getinfo(handles[i], CURLINFO_NAMELOOKUP_TIME, &value);
            cJSON_AddNumberToObject(m, "dnsSeconds", value);
            curl_easy_getinfo(handles[i], CURLINFO_CONNECT_TIME, &value);
            cJSON_AddNumberToObject(m, "connectSeconds", value);
            curl_easy_getinfo(handles[i], CURLINFO_STARTTRANSFER_TIME, &value);
            cJSON_AddNumberToObject(m, "firstByteSeconds", value);
            char *url = NULL, *host = NULL;
            CURLU *parsed = curl_url();
            curl_easy_getinfo(handles[i], CURLINFO_EFFECTIVE_URL, &url);
            if (parsed && url && !curl_url_set(parsed, CURLUPART_URL, url, 0) &&
                !curl_url_get(parsed, CURLUPART_HOST, &host, 0))
                cJSON_AddStringToObject(m, "server", host);
            curl_free(host); curl_url_cleanup(parsed);
        }
#endif
        if (added[i])
            curl_multi_remove_handle(multi, handles[i]);
        if (handles[i])
            curl_easy_cleanup(handles[i]);
    }
    curl_multi_cleanup(multi);
    if (result != CURLE_OK && !owner->error[0])
        snprintf(owner->error, sizeof owner->error, "Transfer interrupted: %s.",
                 curl_easy_strerror(result));
    return result;
}

/* exFAT USB writes cannot cheaply leave holes. Requesting eighths of a large
 * game writes tens of GB ahead and can block the entire volume while the gap
 * is allocated. Keep eight network requests, but bound their combined span to
 * 8 MiB and feed the existing writer in ascending order. The multi handle keeps
 * connections reusable across windows. Memory is capped at 8 MiB in addition
 * to the writer's 8 MiB queue; checkpoints still cover flushed bytes only. */
static bool usb_destination(const Job *j) {
#ifdef ORBIT_TEST
    const char *usb = getenv("ORBIT_TEST_USB_STORAGE");
    if (usb && !strcmp(usb, "1")) return true;
#endif
    return !strncmp(j->storage_id, "usb", 3) && strlen(j->storage_id) == 4 &&
           j->storage_id[3] >= '0' && j->storage_id[3] <= '7' &&
           !strncmp(j->root, "/mnt/usb", 8) && strlen(j->root) == 9 &&
           j->root[8] == j->storage_id[3];
}
static CURLcode run_usb_ranges(Transfer *owner, struct curl_slist *conditions) {
    /* Continuous sliding ring over TRANSFER_BUFFER_BYTES (8 MiB): as soon as the
     * head chunk finishes, it flushes in-order to the writer and its handle starts
     * the next chunk immediately without waiting for the rest of the batch. */
    const unsigned connections = owner->job->transfer_connections ? owner->job->transfer_connections : 1;
    unsigned active_conns = connections;
    unsigned safe_ceiling = connections;
    unsigned limit_hits[ORBIT_MAX_RANGES + 1] = {0};
    unsigned clean_done = 0;
    double last_limit_s = 0.0;
    double cooldown_until = 0.0;
    const unsigned most = owner->connections > connections ? owner->connections : connections;
    const unsigned share = most > owner->job->range_count ? most : owner->job->range_count;
    const size_t chunk = TRANSFER_BUFFER_BYTES / share;
    unsigned char *memory = malloc(TRANSFER_BUFFER_BYTES);
    CURLM *multi = curl_multi_init();
    CURLcode result = CURLE_OK;
    if (!memory || !multi) { result = CURLE_OUT_OF_MEMORY; goto done; }
    curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_conns);
    curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_conns);
    curl_multi_setopt(multi, CURLMOPT_PIPELINING, 0L);

    for (unsigned segment = 0; segment < owner->job->range_count; segment++) {
        int64_t base = range_boundary(transfer_span(owner), owner->job->range_count, segment);
        int64_t limit = range_boundary(transfer_span(owner), owner->job->range_count, segment + 1);
        int64_t next = base + owner->live[segment];
        if (next >= limit) continue;

        CURL *handles[ORBIT_MAX_RANGES] = {0};
        bool added[ORBIT_MAX_RANGES] = {false};
        bool slot_done[ORBIT_MAX_RANGES] = {false};
        double again[ORBIT_MAX_RANGES] = {0};
        unsigned attempts[ORBIT_MAX_RANGES] = {0};
        unsigned rate_416_retries[ORBIT_MAX_RANGES] = {0};
        Transfer parts[ORBIT_MAX_RANGES] = {0};
        unsigned head = 0, in_ring = 0;

        for (;;) {
            if (controlled(owner) || owner->error[0]) {
                result = CURLE_ABORTED_BY_CALLBACK;
                break;
            }
            double now_s = seconds();
            bool in_cooldown = now_s < cooldown_until;
            /* Fill available ring slots up to `active_conns`. */
            while (!in_cooldown && in_ring < active_conns && next < limit) {
                unsigned idx = (head + in_ring) % connections;
                int64_t end = limit - next < (int64_t)chunk ? limit : next + (int64_t)chunk;
                parts[idx] = (Transfer){.job = owner->job, .release = owner->release,
                    .fd = owner->fd, .owner = owner, .segment = (int)segment,
                    .offset = next, .limit = end, .window_buffer = memory + idx * chunk};
                slot_done[idx] = false;
                again[idx] = 0.0;
                attempts[idx] = owner->job->attempts;
                rate_416_retries[idx] = 0;
                if (!handles[idx]) {
                    handles[idx] = request(&parts[idx]);
                    if (!handles[idx]) { result = CURLE_FAILED_INIT; break; }
                } else {
                    parts[idx].via_direct = owner->direct && owner->direct[0];
                    parts[idx].handle = handles[idx];
                    curl_easy_setopt(handles[idx], CURLOPT_URL,
                                     parts[idx].via_direct ? owner->direct : owner->release->url);
                }
                set_range(handles[idx], next, end, conditions);
                if (curl_multi_add_handle(multi, handles[idx]) != CURLM_OK) {
                    result = CURLE_FAILED_INIT;
                    break;
                }
                added[idx] = true;
                next = end;
                in_ring++;
            }
            if (result != CURLE_OK) break;

            /* Relaunch any retries whose backoff elapsed. */
            bool waiting = in_cooldown;
            for (unsigned k = 0; k < in_ring; k++) {
                unsigned idx = (head + k) % connections;
                if (again[idx] <= 0.0) continue;
                waiting = true;
                if (in_cooldown || now_s < again[idx]) continue;
                Transfer *part = &parts[idx];
                part->written = 0;
                part->accepted = false;
                part->status = 0;
                part->error[0] = 0;
                set_range(handles[idx], part->offset, part->limit, conditions);
                if (curl_multi_add_handle(multi, handles[idx]) != CURLM_OK) {
                    result = CURLE_FAILED_INIT;
                    break;
                }
                added[idx] = true;
                again[idx] = 0.0;
            }
            if (result != CURLE_OK) break;

            int running = 0;
            CURLMcode mrc = curl_multi_perform(multi, &running);
            if (mrc != CURLM_OK) { result = CURLE_FAILED_INIT; break; }

            int remaining = 0;
            CURLMsg *message = NULL;
            while ((message = curl_multi_info_read(multi, &remaining))) {
                if (message->msg != CURLMSG_DONE) continue;
                for (unsigned i = 0; i < connections; i++) {
                    if (message->easy_handle != handles[i]) continue;
                    Transfer *part = &parts[i];
                    if (added[i]) {
                        curl_multi_remove_handle(multi, handles[i]);
                        added[i] = false;
                    }
                    if (message->data.result != CURLE_OK || !part->accepted ||
                        part->offset + part->written != part->limit) {
                        if (part->via_direct && !controlled(owner)) {
                            owner->direct[0] = 0;
                            pthread_mutex_lock(&orbit.mutex);
                            OPENSSL_cleanse(owner->job->resolved_url, sizeof owner->job->resolved_url);
                            pthread_mutex_unlock(&orbit.mutex);
                            part->via_direct = false;
                            curl_easy_setopt(handles[i], CURLOPT_URL, part->release->url);
                            again[i] = seconds();
                            waiting = true;
                            continue;
                        }
                        bool short_read = part->accepted && part->status == 206 && !part->error[0] &&
                            part->offset + part->written < part->limit &&
                            (message->data.result == CURLE_OK ||
                             message->data.result == CURLE_PARTIAL_FILE ||
                             message->data.result == CURLE_RECV_ERROR);
                        pthread_mutex_lock(&orbit.mutex);
                        bool retry = short_read && attempts[i] < orbit.download_policy.retries &&
                            orbit.download_policy.delay <= 30;
                        if (retry) {
                            attempts[i]++;
                            if (owner->job->attempts < attempts[i]) owner->job->attempts = attempts[i];
                            again[i] = seconds() + (double)orbit.download_policy.delay;
                            state_save_locked();
                        }
                        pthread_mutex_unlock(&orbit.mutex);
                        if (retry) { waiting = true; continue; }
                        bool spurious_416 = part->status == 416 && !controlled(owner) &&
                                            part->offset < part->release->size &&
                                            part->limit <= part->release->size;
                        if (spurious_416) {
                            if (part->written > 0) rate_416_retries[i] = 0;
                            if (rate_416_retries[i] < 6U) {
                                double cd_now = seconds();
                                if (cd_now >= cooldown_until) {
                                    cooldown_until = cd_now + transfer_416_cooldown_secs();
                                    clean_done = 0;
                                    last_limit_s = cd_now;
                                    if (active_conns <= ORBIT_MAX_RANGES)
                                        limit_hits[active_conns]++;
                                    if (active_conns > 2 && active_conns <= ORBIT_MAX_RANGES &&
                                        limit_hits[active_conns] >= 2 && active_conns - 1 < safe_ceiling)
                                        safe_ceiling = active_conns - 1;
                                    if (active_conns > 2 || (active_conns == 2 && limit_hits[2] >= 2)) {
                                        active_conns = step_down_conns(active_conns);
                                        if (active_conns >= 2 || limit_hits[2] >= 2) {
                                            char host[128] = "";
                                            link_host(owner->direct && owner->direct[0] ? owner->direct : owner->release->url, host, sizeof host);
                                            host_rate_limit_record(host, active_conns);
                                        }
                                        curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_conns);
                                        curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_conns);
                                        pthread_mutex_lock(&orbit.mutex);
                                        owner->job->transfer_connections = active_conns;
                                        pthread_cond_broadcast(&orbit.changed);
                                        pthread_mutex_unlock(&orbit.mutex);
                                    }
                                }
                                rate_416_retries[i]++;
                                again[i] = cooldown_until;
                                waiting = true;
                                continue;
                            }
                        }
                        if (part->retry_at > owner->retry_at)
                            owner->retry_at = part->retry_at;
                        if (result != CURLE_OK && part->status != 429 && part->status != 503)
                            continue;
                        if (part->status == 416)
                            result = CURLE_RANGE_ERROR;
                        else
                            result = message->data.result == CURLE_OK
                                         ? (part->accepted ? CURLE_PARTIAL_FILE : CURLE_RANGE_ERROR)
                                         : message->data.result;
                        owner->status = part->status;
                        if (!owner->error[0]) {
                            if (part->error[0])
                                copy_text(owner->error, sizeof owner->error, part->error);
                            else
                                snprintf(owner->error, sizeof owner->error,
                                         "Transfer failed (HTTP %ld, %s).", part->status,
                                         curl_easy_strerror(result));
                        }
                    } else {
                        slot_done[i] = true;
                        if (!part->via_direct) remember_storage(owner, handles[i]);
                        clean_done++;
                        double up_s = seconds();
                        unsigned need_done = active_conns * 2U;
                        if (need_done < 2U) need_done = 2U;
                        if (need_done > 12U) need_done = 12U;
                        if (active_conns < safe_ceiling && clean_done >= need_done &&
                            (last_limit_s == 0.0 || up_s - last_limit_s >= 30.0)) {
                            active_conns++;
                            clean_done = 0;
                            last_limit_s = up_s;
                            if (active_conns == 2) limit_hits[2] = 0;
                            else if (active_conns <= ORBIT_MAX_RANGES && limit_hits[active_conns] > 0)
                                limit_hits[active_conns]--;
                            char host[128] = "";
                            link_host(owner->direct && owner->direct[0] ? owner->direct : owner->release->url, host, sizeof host);
                            host_rate_limit_success(host, active_conns);
                            curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)active_conns);
                            curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)active_conns);
                            pthread_mutex_lock(&orbit.mutex);
                            owner->job->transfer_connections = active_conns;
                            pthread_cond_broadcast(&orbit.changed);
                            pthread_mutex_unlock(&orbit.mutex);
                        }
                    }
                }
            }
            if (result != CURLE_OK) break;

            /* Flush all consecutive completed chunks from `head` in ascending order. */
            bool flushed_any = false;
            double before_write = seconds();
            while (in_ring > 0 && slot_done[head]) {
                if (transfer_writer_enqueue(owner->writer, segment, parts[head].window_buffer,
                                            (size_t)parts[head].written)) {
                    result = CURLE_ABORTED_BY_CALLBACK;
                    break;
                }
                owner->live[segment] += parts[head].written;
                slot_done[head] = false;
                head = (head + 1) % connections;
                in_ring--;
                flushed_any = true;
            }
            if (flushed_any && seconds() - before_write > 0.25)
                owner->health = (DownloadHealth){seconds(), owner->network_bytes};
            if (result != CURLE_OK) break;

            if (in_ring == 0 && next >= limit) break;
            if (flushed_any && next < limit) continue;

            if (!running && waiting) owner->health = (DownloadHealth){seconds(), owner->network_bytes};
            if (curl_multi_poll(multi, NULL, 0, 200, NULL) != CURLM_OK) {
                result = CURLE_FAILED_INIT;
                break;
            }
        }
        for (unsigned i = 0; i < connections; i++) {
            if (added[i]) curl_multi_remove_handle(multi, handles[i]);
            if (handles[i]) curl_easy_cleanup(handles[i]);
        }
        if (result != CURLE_OK) goto done;
        if (transfer_writer_drain(owner->writer)) {
            result = CURLE_ABORTED_BY_CALLBACK;
            goto done;
        }
    }
done:
    if (multi) curl_multi_cleanup(multi);
    free(memory);
    if (result != CURLE_OK && !owner->error[0])
        snprintf(owner->error, sizeof owner->error, "Transfer interrupted: %s.", curl_easy_strerror(result));
    return result;
}

#ifdef ORBIT_BENCHMARK
static void sample_hash(int fd, int64_t bytes, cJSON *out) {
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    if (!ctx) return;
    bool ok=EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1;
    unsigned char block[65536], hash[32];
    int64_t offset=0;
    while(ok && offset<bytes) {
        size_t amount=bytes-offset<(int64_t)sizeof block ? (size_t)(bytes-offset) : sizeof block;
        ssize_t n=pread(fd,block,amount,offset);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) { ok=false; break; }
        ok=EVP_DigestUpdate(ctx,block,(size_t)n)==1; offset+=n;
    }
    unsigned length=0;
    if(ok) ok=EVP_DigestFinal_ex(ctx,hash,&length)==1 && length==32;
    EVP_MD_CTX_free(ctx);
    if(ok) {
        char hex[65];
        for(unsigned i=0;i<32;i++) snprintf(hex+2*i,3,"%02x",hash[i]);
        cJSON_AddStringToObject(out,"sampleSha256",hex);
    }
}
/* Bounded prefix sampling with the production request/validation/range engine,
 * writer and state checkpoints. Only the isolated benchmark ELF exposes this.
 * The caller owns an exclusive temporary fd and an isolated Orbit state directory.
 * release.size remains the real remote size for HTTP validation; job.total is
 * the bounded local prefix so tail ranges never create a game-sized sparse file. */
cJSON *transfer_benchmark(Job *j, int fd, unsigned count, int64_t bytes, unsigned duration,
                          long socket_buffer, long curl_buffer) {
    cJSON *out = cJSON_CreateObject();
    Transfer t = {.job=j, .release=&j->release, .fd=fd, .limit=j->release.size,
                  .length=-1, .probe=true, .socket_buffer=socket_buffer, .curl_buffer=curl_buffer};
    CURLcode rc = CURLE_OK;
    struct curl_slist *conditions = NULL;
    double began = seconds();
    if ((count != 2 && count != 4 && count != 8 && count != 16) || bytes < 1024*1024 || bytes > 512LL*1024*1024 ||
        bytes >= j->release.size || duration < 1 || duration > 90 ||
        (socket_buffer && socket_buffer != 256*1024 && socket_buffer != 1024*1024) ||
        (curl_buffer && curl_buffer != 256*1024) || !provider_supported(&j->release)) {
        copy_text(t.error, sizeof t.error, "Invalid bounded benchmark configuration.");
        goto finish_benchmark;
    }
    if (provider_browser_source(j->release.source)) {
        if (range_support(&t, NULL, &rc) != 1) goto finish_benchmark;
    } else {
        CURL *c = request(&t);
        if (!c) { rc = CURLE_FAILED_INIT; goto finish_benchmark; }
        curl_easy_setopt(c, CURLOPT_NOBODY, 1L);
        curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
        rc = curl_easy_perform(c);
        curl_easy_cleanup(c);
        if (rc != CURLE_OK || t.status != 200) goto finish_benchmark;
    }
    if (t.length != j->release.size || !strong_etag(t.etag)) {
        copy_text(t.error, sizeof t.error, "Benchmark requires the expected file size and strong ETag.");
        goto finish_benchmark;
    }
    copy_text(j->etag, sizeof j->etag, t.etag);
    char identity[300]; snprintf(identity, sizeof identity, "If-Match: %s", t.etag);
    conditions = curl_slist_append(NULL, identity);
    if (!conditions) { rc = CURLE_OUT_OF_MEMORY; goto finish_benchmark; }
    if (!strcmp(j->release.source, "archive") && range_support(&t, conditions, &rc) != 1)
        goto finish_benchmark;
    j->range_count = count; j->segmented = true; j->total = bytes; j->transfer_connections = count;
    t.sample_span = bytes; t.probe = false;
    if (fsync(fd) || state_save_locked()) {
        copy_text(t.error, sizeof t.error, "Benchmark state could not be saved.");
        goto finish_benchmark;
    }
    cJSON_AddNumberToObject(out, "preflightSeconds", seconds() - began);
    t.started = seconds(); t.deadline = t.started + duration;
    t.writer = transfer_writer_start(j, fd, t.started, t.error, sizeof t.error);
    if (!t.writer) goto finish_benchmark;
    t.metrics = cJSON_AddArrayToObject(out, "ranges");
    t.speed_samples = cJSON_AddArrayToObject(out, "speedSamples");
    t.last_sample = t.started;
    cJSON *initial_sample = cJSON_CreateObject();
    cJSON_AddNumberToObject(initial_sample, "seconds", 0);
    cJSON_AddNumberToObject(initial_sample, "bytes", 0);
    cJSON_AddItemToArray(t.speed_samples, initial_sample);
    rc = run_ranges(&t, conditions);
    /* curl's millisecond timeout is rounded down when handles are prepared. */
    cJSON_AddBoolToObject(out, "timeLimitReached", seconds() >= t.deadline ||
        (rc == CURLE_OPERATION_TIMEDOUT && seconds() + .01 >= t.deadline));
    cJSON_AddNumberToObject(out, "networkSeconds", seconds() - t.started);
    cJSON *last_sample = cJSON_CreateObject();
    cJSON_AddNumberToObject(last_sample, "seconds", seconds() - t.started);
    cJSON_AddNumberToObject(last_sample, "bytes", (double)t.enqueued);
    cJSON_AddItemToArray(t.speed_samples, last_sample);
    bool writer_ok = transfer_writer_finish(t.writer, t.error, sizeof t.error) == 0;
    cJSON_AddBoolToObject(out, "writerSucceeded", writer_ok);
    if (!writer_ok) rc = CURLE_WRITE_ERROR;
    t.writer = NULL;
    cJSON_AddNumberToObject(out, "transferSeconds", seconds() - t.started);
    cJSON_AddNumberToObject(out, "MBps", j->received / (seconds() - t.started) / 1000000.0);
    if(rc==CURLE_OK && j->received==bytes) sample_hash(fd,bytes,out);
finish_benchmark:
    curl_slist_free_all(conditions);
    cJSON_AddStringToObject(out, "error", t.error);
    cJSON_AddNumberToObject(out, "curlCode", rc);
    cJSON_AddNumberToObject(out, "preflightStatus", t.status);
    cJSON_AddNumberToObject(out, "retryAt", (double)t.retry_at);
    cJSON_AddNumberToObject(out, "bytes", (double)j->received);
    cJSON_AddNumberToObject(out, "connections", count);
    cJSON_AddNumberToObject(out, "socketBufferRequested", socket_buffer);
    cJSON_AddNumberToObject(out, "curlBufferRequested", curl_buffer);
    cJSON_AddNumberToObject(out, "peakBufferedBytes", (double)j->transfer_stats.peak_buffered);
    cJSON_AddNumberToObject(out, "bufferWaitSeconds", j->transfer_stats.buffer_wait_seconds);
    cJSON_AddNumberToObject(out, "writeSeconds", j->transfer_stats.write_seconds);
    cJSON_AddNumberToObject(out, "syncSeconds", j->transfer_stats.sync_seconds);
    cJSON_AddNumberToObject(out, "writeCalls", (double)j->transfer_stats.write_calls);
    cJSON_AddNumberToObject(out, "syncCalls", (double)j->transfer_stats.sync_calls);
    forget_storage(&t);
    return out;
}
#endif
static bool checksum(Transfer *t) {
    if (!t->release->sha256[0])
        return true;
    if (lseek(t->fd, 0, SEEK_SET) < 0)
        return false;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        return false;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    unsigned char block[65536]; /* Each download worker owns its checksum buffer. */
    unsigned char digest[32] = {0};
    unsigned length = 0;
    while (ok) {
        ssize_t n = read(t->fd, block, sizeof block);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            ok = false;
            break;
        }
        if (!n)
            break;
        if (controlled(t)) {
            ok = false;
            break;
        }
        ok = EVP_DigestUpdate(ctx, block, (size_t)n) == 1;
    }
    if (ok)
        ok = EVP_DigestFinal_ex(ctx, digest, &length) == 1;
    EVP_MD_CTX_free(ctx);
    char hex[65];
    for (unsigned i = 0; i < 32; i++)
        snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    return ok && length == 32 && !strcmp(hex, t->release->sha256);
}
static unsigned retry_source(const Job *j) {
    if (!strcmp(j->delivery, "torbox")) return 5;
    if (!strcmp(j->release.source, "vikingfile")) return 1;
    if (!strcmp(j->release.source, "akirabox")) return 2;
    if (!strcmp(j->release.source, "datanodes")) return 3;
    if (!strcmp(j->release.source, "1fichier")) return 4;
    return 0;
}
static bool retryable(long status, CURLcode rc) {
    return status == 408 || status == 429 || status == 500 || status == 503 || status == 502 || status == 504 ||
           rc == CURLE_COULDNT_CONNECT || rc == CURLE_COULDNT_RESOLVE_HOST ||
           rc == CURLE_OPERATION_TIMEDOUT || rc == CURLE_RECV_ERROR || rc == CURLE_PARTIAL_FILE ||
           rc == CURLE_SEND_ERROR || rc == CURLE_GOT_NOTHING;
}
typedef struct {
    Job *job;
    double started;
    int64_t sampled;
} ExtractionProgress;
static void extraction_progress(void *context, int64_t written) {
    ExtractionProgress *p = context;
    double now = seconds(), elapsed = now - p->started;
    pthread_mutex_lock(&orbit.mutex);
    p->job->extracted = written;
    if (written < p->sampled) { p->sampled = 0; p->started = now; p->job->speed = 0; }
    else if (elapsed >= 0.5) {
        p->job->speed = (double)(written - p->sampled) / elapsed;
        p->sampled = written; p->started = now;
    }
    pthread_mutex_unlock(&orbit.mutex);
#ifdef ORBIT_TEST
    /* Lets tests pause, cancel or stop Orbit while an extraction is running. */
    const char *delay = getenv("ORBIT_TEST_EXTRACT_DELAY_MS");
    if (delay) {
        struct timespec pause = {.tv_sec = atoi(delay) / 1000, .tv_nsec = (atoi(delay) % 1000) * 1000000L};
        nanosleep(&pause, NULL);
    }
#endif
}
/* Unpacking needs room for the archive's files beside what other downloads still need.
 * Checked just before it starts, with the drive's own free space; 3 when it doesn't fit. */
static int unpack_room(Job *j, int dir, uint64_t bytes, char *error, size_t cap) {
    struct statvfs fs;
    uint64_t free_bytes = fstatvfs(dir, &fs) ? 0 : (uint64_t)fs.f_bavail * (fs.f_frsize ? fs.f_frsize : fs.f_bsize);
#ifdef ORBIT_TEST
    const char *limited = getenv("ORBIT_TEST_EXTRACT_FREE_BYTES");
    if (limited) free_bytes = strtoull(limited, NULL, 10);
#endif
    pthread_mutex_lock(&orbit.mutex);
    bool fits = job_unpack_fits_locked(j, free_bytes, bytes);
    pthread_mutex_unlock(&orbit.mutex);
    if (fits) return 0;
    copy_text(error, cap, "Not enough free space to unpack this download. Free up space on its drive, then select Resume. The downloaded archive was kept.");
    return 3;
}
/* The verified archive is still `partial`. Extract it, then delete it or keep it
 * under its own name, as the setting asks. 0 when complete, 1 when paused, 3 when
 * there is no room to unpack it (unpack_room()). */
static int extract_job(Job *j, int dir, const char *partial, char *note, size_t note_cap,
                       char *error, size_t cap) {
    char path[540], folder[160];
    snprintf(path, sizeof path, "%s/homebrew", j->root);
    /* Several top-level entries go into one folder named after the archive. */
    copy_text(folder, sizeof folder, j->filename);
    char *dot = strrchr(folder, '.');
    if (dot && dot != folder) *dot = 0;
    pthread_mutex_lock(&orbit.mutex);
    copy_text(j->status, sizeof j->status, "waiting-extraction");
    j->extracted = 0;
    j->archive_locked = false;
    j->speed = 0;
    j->output[0] = 0;
    bool keep = !orbit.delete_archives;
    state_save_locked();
    pthread_mutex_unlock(&orbit.mutex);
    ExtractionProgress progress = {.job = j};
    Extraction x = {.dir = dir, .path = path, .archive = partial, .job_id = j->id,
                    .compression = j->release.compression, .folder = folder,
                    .password = j->archive_password[0] ? j->archive_password : j->release.archive_password,
                    .expected = j->release.extracted_size, .pause = &j->pause,
                    .cancel = &j->cancel, .stop = &orbit.stop,
                    .progress = extraction_progress, .context = &progress};
    while (pthread_mutex_trylock(&extraction_mutex)) {
        if (j->pause || j->cancel || orbit.stop) return 1;
        struct timespec wait = {.tv_sec = 0, .tv_nsec = 50000000};
        nanosleep(&wait, NULL);
    }
    pthread_mutex_lock(&orbit.mutex);
    copy_text(j->status, sizeof j->status, j->release.archive_unverified ? "inspecting" : "extracting");
    state_save_locked();
    diagnostics_event_locked("extract-start", j, 0, 0);
    pthread_mutex_unlock(&orbit.mutex);
    int rc = 0;
    if (j->release.archive_unverified) {
        int64_t inspected = 0;
        char format[12];
        rc = inspect_archive(&x, &inspected, format, error, cap);
        if (!rc) {
            pthread_mutex_lock(&orbit.mutex);
            j->inspected_size = inspected;
            copy_text(j->inspected_format, sizeof j->inspected_format, format);
            state_save_locked();
            pthread_mutex_unlock(&orbit.mutex);
            rc = unpack_room(j, dir, inspected > 0 ? (uint64_t)inspected : 0, error, cap);
            if (!rc) {
                pthread_mutex_lock(&orbit.mutex);
                x.expected = inspected;
                copy_text(j->status, sizeof j->status, "extracting");
                state_save_locked();
                pthread_mutex_unlock(&orbit.mutex);
            }
        }
    } else if (j->release.extracted_size > 0) {
        rc = unpack_room(j, dir, (uint64_t)j->release.extracted_size, error, cap);
    }
    if (!rc) { progress.started = seconds(); rc = extract_archive(&x, error, cap); }
    pthread_mutex_unlock(&extraction_mutex);
    orbit_trace("extract: finished %d", rc);
    if (rc) {
        pthread_mutex_lock(&orbit.mutex);
        j->extracted = 0; /* The staging folder is gone; nothing is reserved by it. */
        j->archive_locked = rc == -2; /* only then is a password worth asking for */
        pthread_mutex_unlock(&orbit.mutex);
        return rc;
    }
    uint32_t required = !strcmp(j->release.platform, "ps4") ? firmware_extracted(dir, x.output) : 0;
    orbit_trace("extract: firmware read");
    bool backport = !strcmp(j->release.platform, "ps5") && firmware_backport(dir, x.output);
    bool kept = keep && !extract_publish_file(dir, partial, dir, j->filename);
    if (!keep) unlinkat(dir, partial, 0);
    else if (!kept)
        snprintf(note, note_cap, "Extracted. %s was in use, so the archive was kept as %s.",
                 j->filename, partial);
    fsync(dir);
    pthread_mutex_lock(&orbit.mutex);
    copy_text(j->output, sizeof j->output, x.output);
    j->extracted_firmware = required;
    j->extracted_backport = backport;
    j->archive_kept = kept;
    j->archive_ready = false;
    pthread_mutex_unlock(&orbit.mutex);
    return 0;
}
/* Converts a stream job whose upstream server rejected byte ranges (HTTP 416 /
 * CURLE_RANGE_ERROR / unsupported range probe) into a normal sequential direct
 * download from byte 0 with auto-install enabled. Called with orbit.mutex held. */
static int fallback_stream_to_direct_locked(Job *j, long http_status, int curl_code,
                                            char *err, size_t cap) {
    bool valid_url = !strcmp(j->release.source, "link") ? link_release_valid(&j->release)
                                                        : link_url_allowed(j->release.url);
    if (!valid_url) {
        copy_text(err, cap, http_status == 200
            ? "This server doesn't support byte ranges. Use an HTTPS link to download normally."
            : "This server rejected byte ranges (HTTP 416). Use an HTTPS link to download normally.");
        return -1;
    }
    Storage drives[ORBIT_MAX_STORAGE];
    size_t count = storage_list(drives);
    Storage chosen = {0};
    bool found = false, saw_space = false, saw_conflict = false;
    uint64_t need = job_space_needed(&j->release);
    /* Prefer orbit.preferred_storage, then internal, then any drive with room. */
    for (int pass = 0; pass < 3 && !found; pass++) {
        for (size_t i = 0; i < count; i++) {
            if (pass == 0 && (!orbit.preferred_storage[0] || strcmp(drives[i].id, orbit.preferred_storage)))
                continue;
            if (pass == 1 && strcmp(drives[i].id, "internal"))
                continue;
            if (!job_space_fits_locked(&drives[i], need)) continue;
            saw_space = true;
            Job probe = {0};
            copy_text(probe.storage_id, sizeof probe.storage_id, drives[i].id);
            copy_text(probe.root, sizeof probe.root, drives[i].root);
            copy_text(probe.filename, sizeof probe.filename, j->filename);
            probe.device = drives[i].device;
            probe.inode = drives[i].inode;
            bool overlap = false;
            for (size_t k = 0; k < orbit.job_count; k++) {
                const Job *other = &orbit.jobs[k];
                if (other != j && other->id[0] && strcmp(other->status, "complete") &&
                    (strcmp(other->status, "cancelled") || job_resumable_cancel_locked(other)) &&
                    job_paths_overlap(other, &probe)) {
                    overlap = true;
                    break;
                }
            }
            if (overlap) { saw_conflict = true; continue; }
            int dir = storage_open(&probe);
            if (dir < 0) continue;
            char partial[192];
            snprintf(partial, sizeof partial, "%s.part", probe.filename);
            struct stat st;
            bool file_exists = !(fstatat(dir, probe.filename, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT);
            bool ok = !file_exists;
            if (ok && fstatat(dir, partial, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (S_ISREG(st.st_mode) && st.st_size == 0)
                    ok = !unlinkat(dir, partial, 0) || errno == ENOENT;
                else {
                    ok = false;
                    file_exists = true;
                }
            } else if (ok) {
                ok = errno == ENOENT;
            }
            if (file_exists) saw_conflict = true;
            if (ok && storage_check_writable(dir)) ok = false;
            close(dir);
            if (ok) {
                chosen = drives[i];
                found = true;
                break;
            }
        }
    }
    if (!found) {
        const char *prefix = http_status == 200
            ? "This server doesn't support byte ranges"
            : "This server rejected byte ranges (HTTP 416)";
        if (saw_conflict)
            snprintf(err, cap, "%s, and a file with this name already exists on storage.", prefix);
        else if (!saw_space)
            snprintf(err, cap, "%s, and there isn't enough free space on storage for a normal download.", prefix);
        else
            snprintf(err, cap, "%s, and Orbit couldn't write to storage for a normal download.", prefix);
        return -1;
    }
    j->stream_task[0] = 0;
    j->stream_token[0] = 0;
    j->stream_content_id[0] = 0;
    j->stream_patch = false;
    copy_text(j->delivery, sizeof j->delivery, "direct");
    j->delivery_phase[0] = 0;
    copy_text(j->storage_id, sizeof j->storage_id, chosen.id);
    copy_text(j->root, sizeof j->root, chosen.root);
    j->device = chosen.device;
    j->inode = chosen.inode;
    (void)storage_mark_locked(j);
    j->force_single = true;
    j->range_fallback_used = true;
    j->auto_install = true;
    j->received = 0;
    j->segmented = false;
    j->range_count = 0;
    memset(j->range_received, 0, sizeof j->range_received);
    j->etag[0] = 0;
    j->modified[0] = 0;
    j->error[0] = 0;
    j->attempts = 0;
    j->retry_at = 0;
    j->transfer_connections = 0;
    j->retry_worker = false;
    copy_text(j->status, sizeof j->status, "queued");
    state_save_locked();
    diagnostics_event_locked("stream-fallback-direct", j, http_status, curl_code);
    return 0;
}
/* Direct-stream PKG install: validates the remote PS4 PKG header over a single
 * Range request, registers it on Orbit's local 127.0.0.1 HTTP Range proxy, and
 * hands the loopback URL straight to PS4 BGFT (1x space, no local staging copy).
 * Paused or recoverably failed tasks keep their BGFT task id and stable proxy
 * token so Resume (and Replace link) continue from where BGFT stopped. */
static void run_stream_job(Job *j) {
    Release resolved = j->release;
    PkgStreamMeta meta = {0};
    char display_title[512] = "";
    char local_url[160] = "";
    char task_id[49] = "";
    char saved_task[49] = "";
    char saved_token[65] = "";
    char saved_cid[49] = "";
    char active_token[65] = "";
    char err[256] = "";
    int slot = -1;
    int64_t expected_size = 0;
    int64_t saved_received = 0;
    long upstream_http = 0;
    int upstream_curl = 0;
    int bgft_error = 0;
    int poll_errors = 0;
    bool done = false;
    bool resuming = false;
    bool probe_no_range = false;
    bool keep_saved_on_mismatch = false;

    char saved_resolved[sizeof ((Release *)0)->url] = "";
    pthread_mutex_lock(&orbit.mutex);
    release_download_title(&j->release, display_title, sizeof display_title);
    if (!display_title[0]) copy_text(display_title, sizeof display_title, j->filename);
    expected_size = j->total > 0 ? j->total : resolved.size;
    copy_text(saved_task, sizeof saved_task, j->stream_task);
    copy_text(saved_token, sizeof saved_token, j->stream_token);
    copy_text(saved_cid, sizeof saved_cid, j->stream_content_id);
    copy_text(saved_resolved, sizeof saved_resolved, j->resolved_url);
    saved_received = j->received > 0 ? j->received : 0;
    resuming = saved_task[0] && saved_token[0];
    if (!resuming) j->received = 0;
    j->speed = 0;
    copy_text(j->delivery_phase, sizeof j->delivery_phase,
              resuming ? "Resuming direct install on PS4…" : "Checking package header…");
    pthread_cond_broadcast(&orbit.changed);
    pthread_mutex_unlock(&orbit.mutex);

    if (atomic_load(&j->cancel) || atomic_load(&j->pause) || atomic_load(&orbit.stop))
        goto finish;

    if (!package_platform_available()) {
        copy_text(err, sizeof err, "Package installation is available on a PS4 running the matching Orbit ELF.");
        goto finish;
    }

    const char *probe_url = (saved_resolved[0] && link_stream_url_allowed(saved_resolved))
                                ? saved_resolved
                                : resolved.url;
    if (pkg_stream_probe(probe_url, resolved.source, &j->cancel, &meta, err, sizeof err) != 0) {
        if (probe_url == saved_resolved &&
            !atomic_load(&j->cancel) && !atomic_load(&j->pause) && !atomic_load(&orbit.stop)) {
            pthread_mutex_lock(&orbit.mutex);
            OPENSSL_cleanse(j->resolved_url, sizeof j->resolved_url);
            pthread_mutex_unlock(&orbit.mutex);
            OPENSSL_cleanse(saved_resolved, sizeof saved_resolved);
            memset(&meta, 0, sizeof meta);
            err[0] = 0;
            probe_url = resolved.url;
            if (pkg_stream_probe(probe_url, resolved.source, &j->cancel, &meta, err, sizeof err) != 0) {
                upstream_http = meta.http_status;
                probe_no_range = meta.unsupported_range;
                goto finish;
            }
        } else {
            upstream_http = meta.http_status;
            probe_no_range = meta.unsupported_range;
            goto finish;
        }
    }

    if (atomic_load(&j->cancel) || atomic_load(&j->pause) || atomic_load(&orbit.stop))
        goto finish;

    if (expected_size > 0 && meta.size != expected_size) {
        copy_text(err, sizeof err, "This link is for a different file (its size differs).");
        if (resuming) keep_saved_on_mismatch = true;
        goto finish;
    }
    if (resuming && saved_cid[0] && strcmp(saved_cid, meta.content_id)) {
        copy_text(err, sizeof err, "This link is for a different package.");
        keep_saved_on_mismatch = true;
        goto finish;
    }

    const char *active_url = (meta.final_url[0] && link_stream_url_allowed(meta.final_url))
                                 ? meta.final_url
                                 : probe_url;
    const char *fallback_url = strcmp(active_url, resolved.url) ? resolved.url : NULL;

    unsigned stream_conns = 1;
    pthread_mutex_lock(&orbit.mutex);
    if (fallback_url)
        copy_text(j->resolved_url, sizeof j->resolved_url, active_url);
    if (!j->force_single) {
        unsigned cfg = orbit.download_connections ? orbit.download_connections : ORBIT_DEFAULT_CONNECTIONS;
        stream_conns = j->transfer_connections > cfg ? j->transfer_connections : cfg;
    }
    pthread_mutex_unlock(&orbit.mutex);

    slot = pkg_stream_register(active_url, fallback_url, resolved.source, meta.size, stream_conns,
                               meta.header, meta.header_len,
                               resuming ? saved_token : NULL, active_token,
                               local_url, sizeof local_url);
    if (slot < 0) {
        copy_text(err, sizeof err, "Could not start the local package stream.");
        goto finish;
    }

    if (!display_title[0]) copy_text(display_title, sizeof display_title, meta.content_id);

    if (resuming) {
        orbit_trace("stream-install: resuming %s (%s)", meta.content_id, saved_task);
        int rrc = package_platform_resume(saved_task);
        pthread_mutex_lock(&orbit.mutex);
        diagnostics_event_result_locked(rrc == 0 ? "stream-resume-ok" : "stream-resume-fail", j, rrc);
        pthread_mutex_unlock(&orbit.mutex);
        if (rrc == 0) {
            copy_text(task_id, sizeof task_id, saved_task);
        } else {
            orbit_trace("stream-install: resume failed for %s (0x%08x); registering fresh task",
                        saved_task, (unsigned)rrc);
            (void)package_platform_cancel(saved_task);
            resuming = false;
            saved_received = 0;
        }
    }
    if (!resuming) {
        PackageRemote remote = {
            .package_type = meta.package_type,
            .size = (uint64_t)meta.size,
            .patch = meta.patch,
        };
        orbit_trace("stream-install: handing %s to PS4 BGFT", meta.content_id);
        int src = package_platform_submit_url(local_url, display_title, meta.content_id, &remote,
                                              task_id, err, sizeof err);
        if (src != 0) {
            if (!err[0]) copy_text(err, sizeof err, "Could not start direct package installation on PS4.");
            goto finish;
        }
        if (!task_id[0]) {
            copy_text(err, sizeof err,
                      "The PS4 accepted this package but did not provide progress. Check the home screen.");
            goto finish;
        }
    }

    pthread_mutex_lock(&orbit.mutex);
    j->total = meta.size;
    j->received = resuming ? saved_received : 0;
    j->speed = 0;
    copy_text(j->stream_task, sizeof j->stream_task, task_id);
    copy_text(j->stream_token, sizeof j->stream_token, active_token);
    copy_text(j->stream_content_id, sizeof j->stream_content_id, meta.content_id);
    j->stream_patch = meta.patch;
    copy_text(j->delivery_phase, sizeof j->delivery_phase, "Installing directly on PS4…");
    state_save_locked();
    pthread_cond_broadcast(&orbit.changed);
    pthread_mutex_unlock(&orbit.mutex);

    double last_t = seconds();
    double last_move_t = last_t;
    uint64_t base_received = resuming ? (uint64_t)saved_received : 0;
    uint64_t last_rx_up = 0, last_sent = 0, last_cur = base_received;
    unsigned last_chunk_mib = 0, last_ring_slots = 0, last_rate_hits = 0;
    double smooth_speed = 0.0;
    for (;;) {
        if (atomic_load(&j->cancel) || atomic_load(&j->pause) || atomic_load(&orbit.stop))
            break;

        pkg_stream_last_error(slot, &upstream_http, &upstream_curl);
        if (upstream_http == 416 || upstream_curl == CURLE_RANGE_ERROR) {
            orbit_trace("stream-install: upstream HTTP %ld / curl %d during stream; falling back to direct",
                        upstream_http, upstream_curl);
            break;
        }

        PackageProgress progress = {0};
        int prc = package_platform_poll_ex(task_id, &progress, false);
        if (prc != 0) {
            if (++poll_errors >= 5) {
                copy_text(err, sizeof err,
                          "Orbit could not confirm installation progress. Check the PS4 home screen.");
                break;
            }
        } else {
            poll_errors = 0;
            uint64_t tot = (uint64_t)meta.size;
            uint64_t sent = pkg_stream_bytes_sent(slot);
            uint64_t rx_up = pkg_stream_bytes_received(slot);
            uint64_t cur = 0;
            bool bgft_remaining = progress.total > 0 && progress.total < tot &&
                                  (resuming || progress.total > 4096ULL);
            if (bgft_remaining) {
                /* On PS4 BGFT, a resumed or internally reconnected task reports
                 * progress.total as the remaining bytes and progress.received from 0. */
                uint64_t already = tot - progress.total;
                if (progress.received > 0)
                    cur = already + progress.received;
                else
                    cur = (already > base_received ? already : base_received) + sent;
            } else if (progress.received > 0 && progress.total == tot) {
                cur = progress.received;
            } else if (progress.received > 0 && progress.total > 0) {
                cur = (uint64_t)((double)progress.received / (double)progress.total * (double)tot);
            } else {
                cur = base_received + sent;
            }
            if (tot && cur > tot) cur = tot;

            /* PS4 BGFT bumps progress.received in coarse multi-MB steps, and
             * in-order proxy flushes pause while ring[head] is behind faster
             * parallel chunks. Measure live upstream bytes received across all
             * active connections for smooth real throughput. */
            double now = seconds();
            double dt = now - last_t;
            int64_t speed_val = -1;
            if (dt >= 0.5) {
                uint64_t delta = 0;
                if (rx_up > last_rx_up) delta = rx_up - last_rx_up;
                else if (rx_up == 0 && sent > last_sent) delta = sent - last_sent;
                else if (rx_up == 0 && sent == 0 && cur > last_cur) delta = cur - last_cur;
                if (delta > 0) {
                    double inst = (double)delta / dt;
                    smooth_speed = smooth_speed > 0.0 ? (0.35 * inst + 0.65 * smooth_speed) : inst;
                    last_move_t = now;
                    last_t = now;
                    last_rx_up = rx_up;
                    last_sent = sent;
                    last_cur = cur;
                    speed_val = (int64_t)smooth_speed;
                } else if (now - last_move_t >= 4.0) {
                    smooth_speed = 0.0;
                    last_t = now;
                    speed_val = 0;
                }
            }

            unsigned live_segs = pkg_stream_active_connections(slot);
            unsigned chunk_mib = 0, ring_slots = 0, rate_hits = 0;
            long rate_status = 0;
            pkg_stream_telemetry(slot, &chunk_mib, &ring_slots, &rate_hits, &rate_status);
            pthread_mutex_lock(&orbit.mutex);
            j->total = meta.size;
            j->received = (int64_t)cur;
            if (speed_val >= 0) j->speed = speed_val;
            if (live_segs > 0) j->transfer_connections = live_segs;
            if (chunk_mib > 0 && (chunk_mib != last_chunk_mib || ring_slots != last_ring_slots)) {
                last_chunk_mib = chunk_mib;
                last_ring_slots = ring_slots;
                diagnostics_event_result_locked("stream-ring", j, (int)(chunk_mib * 100U + ring_slots));
            }
            if (rate_hits > last_rate_hits) {
                last_rate_hits = rate_hits;
                diagnostics_event_locked("stream-rate-limit", j, rate_status, 0);
            }
            pthread_cond_broadcast(&orbit.changed);
            pthread_mutex_unlock(&orbit.mutex);

            if (!strcmp(progress.state, "completed") ||
                (!strcmp(progress.state, "playable") && progress.total && progress.received >= progress.total)) {
                done = true;
                pthread_mutex_lock(&orbit.mutex);
                j->total = meta.size;
                j->received = meta.size;
                pthread_mutex_unlock(&orbit.mutex);
                break;
            }
            if (progress.error || !strcmp(progress.state, "error") || !strcmp(progress.state, "failed") ||
                !strcmp(progress.state, "cancelled") || !strcmp(progress.state, "stopped")) {
                bgft_error = progress.error;
                pkg_stream_last_error(slot, &upstream_http, &upstream_curl);
                if ((uint32_t)progress.error == 0x80990004u) {
                    copy_text(err, sizeof err,
                              "This package can't be installed directly. Download it normally instead.");
                } else if (upstream_http == 401 || upstream_http == 403 || upstream_http == 410) {
                    copy_text(err, sizeof err,
                              "This link expired while installing. Select Replace link, then retry to resume.");
                } else if (upstream_http == 404) {
                    copy_text(err, sizeof err,
                              "The server could not find this package anymore. Select Replace link, then retry to resume.");
                } else if (progress.message[0]) {
                    copy_text(err, sizeof err, progress.message);
                } else {
                    snprintf(err, sizeof err,
                             "Package installation failed (0x%08x). Check the PS4 Downloads screen for details.",
                             (unsigned)progress.error);
                }
                break;
            }
        }

        for (int w = 0; w < 5; w++) {
            if (atomic_load(&j->cancel) || atomic_load(&j->pause) || atomic_load(&orbit.stop))
                break;
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 100000000};
            nanosleep(&ts, NULL);
        }
    }

finish:
    if (slot >= 0)
        pkg_stream_last_error(slot, &upstream_http, &upstream_curl);

    bool want_cancel = atomic_load(&j->cancel);
    bool want_pause = !want_cancel && (atomic_load(&j->pause) || atomic_load(&orbit.stop));
    bool want_416_fallback = !done && !want_cancel && !want_pause && !keep_saved_on_mismatch &&
                             (upstream_http == 416 || upstream_curl == CURLE_RANGE_ERROR ||
                              (probe_no_range && !resuming));
    bool fatal_bgft = ((uint32_t)bgft_error == 0x80990004u ||
                       (uint32_t)bgft_error == 0x80990088u ||
                       (uint32_t)bgft_error == 0x80990015u ||
                       poll_errors >= 5);
    bool keep_for_resume = !done && !want_cancel && !want_416_fallback && !fatal_bgft &&
                           (task_id[0] || (resuming && saved_task[0]));

    int pause_result = 0;
    bool did_pause = false;
    if (!done && task_id[0] && keep_for_resume) {
        /* Pause BGFT FIRST while the loopback proxy slot is still serving so it
         * checkpoints cleanly instead of aborting on an abrupt TCP disconnect. */
        pause_result = package_platform_pause(task_id);
        did_pause = true;
        struct timespec settle = {.tv_sec = 0, .tv_nsec = 150000000L};
        nanosleep(&settle, NULL);
        if (slot >= 0) pkg_stream_cancel(slot);
    } else {
        if (slot >= 0 && !done)
            pkg_stream_cancel(slot);
        if (!done && task_id[0])
            (void)package_platform_cancel(task_id);
        else if (!done && !keep_for_resume && saved_task[0])
            (void)package_platform_cancel(saved_task);
    }
    if (slot >= 0)
        pkg_stream_unregister(slot);

    OPENSSL_cleanse(resolved.url, sizeof resolved.url);
    OPENSSL_cleanse(saved_resolved, sizeof saved_resolved);
    OPENSSL_cleanse(meta.final_url, sizeof meta.final_url);

    bool notify_done = false, notify_err = false, fell_back = false;
    pthread_mutex_lock(&orbit.mutex);
    if (did_pause)
        diagnostics_event_result_locked("stream-pause", j, pause_result);
    j->speed = 0;
    j->transfer_connections = 0;
    j->retry_worker = false;
    if (done) {
        j->stream_task[0] = 0;
        j->stream_token[0] = 0;
        j->stream_content_id[0] = 0;
        j->stream_patch = false;
        OPENSSL_cleanse(j->resolved_url, sizeof j->resolved_url);
        copy_text(j->status, sizeof j->status, "complete");
        copy_text(j->verification, sizeof j->verification, "size");
        copy_text(j->delivery_phase, sizeof j->delivery_phase, "Installed directly on PS4.");
        j->error[0] = 0;
        notify_done = true;
    } else if (want_cancel) {
        j->stream_task[0] = 0;
        j->stream_token[0] = 0;
        j->stream_content_id[0] = 0;
        j->stream_patch = false;
        OPENSSL_cleanse(j->resolved_url, sizeof j->resolved_url);
        j->received = 0;
        copy_text(j->status, sizeof j->status, "cancelled");
        j->delivery_phase[0] = 0;
        j->error[0] = 0;
    } else if (want_pause) {
        if (!keep_for_resume) {
            j->stream_task[0] = 0;
            j->stream_token[0] = 0;
            j->stream_content_id[0] = 0;
            j->stream_patch = false;
        }
        copy_text(j->status, sizeof j->status, "paused");
        copy_text(j->delivery_phase, sizeof j->delivery_phase,
                  keep_for_resume ? "Paused. Resume to continue installing." : "");
        j->error[0] = 0;
    } else if (want_416_fallback &&
               fallback_stream_to_direct_locked(j, upstream_http, upstream_curl, err, sizeof err) == 0) {
        fell_back = true;
    } else {
        if (!keep_for_resume) {
            j->stream_task[0] = 0;
            j->stream_token[0] = 0;
            j->stream_content_id[0] = 0;
            j->stream_patch = false;
        }
        copy_text(j->status, sizeof j->status, "error");
        j->delivery_phase[0] = 0;
        copy_text(j->error, sizeof j->error, err[0] ? err : "Direct package installation failed.");
        notify_err = true;
    }
    if (!fell_back) {
        state_save_locked();
        if (done) {
            power_download_completed();
            packages_record_stream_installed(j, meta.content_id[0] ? meta.content_id : saved_cid);
        } else if (notify_err) {
            power_installation_failed();
        }
        diagnostics_event_locked("stream-install-end", j, upstream_http, upstream_curl);
    }
    pthread_cond_broadcast(&orbit.changed);
    pthread_mutex_unlock(&orbit.mutex);

    packages_release_stream();
    orbit_wake_downloads();
    if (!fell_back && notify_err)
        (void)diagnostics_usb_export_error("stream-install", "job-error",
                                           upstream_curl ? upstream_curl : (int)upstream_http, false);
    if (!fell_back && (notify_done || notify_err))
        notify_install(display_title, notify_done, 0);
}
static void run_job(Job *j) {
    if (!strcmp(j->delivery, "stream")) {
        run_stream_job(j);
        return;
    }
    Release resolved = j->release;
    Release *r = &resolved;
    Transfer t = {.job = j,
                  .release = r,
                  .fd = -1,
                  .length = -1,
                  .start = -1,
                  .end = -1,
                  .total = -1,
                  .limit = r->size,
                  .probe = true};
    memcpy(t.live, j->range_received, sizeof t.live);
    pthread_mutex_lock(&orbit.mutex);
    t.policy = orbit.download_policy;
    if (j->resolved_url[0] && (!guarded(&t) || address_allowed(&t, j->resolved_url))) {
        t.direct = malloc(8192);
        if (t.direct) copy_text(t.direct, 8192, j->resolved_url);
    }
    pthread_mutex_unlock(&orbit.mutex);
    int dir = -1;
    char partial[192], note[256] = "";
    snprintf(partial, sizeof partial, "%s.part", j->filename);
    CURLcode rc = CURLE_OK;
    CURL *c = NULL;
    struct curl_slist *conditions = NULL;
    bool done = false, debrid_waiting = false, probe_no_range = false;
    bool writer_failed = false, fallback_ready = false;
    int unpacked = -1; /* extract_job(): 3 when there was no room to unpack */
    if (controlled(&t)) goto finish;
    pthread_mutex_lock(&orbit.mutex);
    /* A drive the console remounted is recognised; an unmarked one gets its mark. */
    if (storage_rebind_locked(j) && storage_mark_locked(j)) (void)state_save_locked();
    pthread_mutex_unlock(&orbit.mutex);
    dir = storage_open(j);
    if (dir < 0 || storage_check_writable(dir)) {
        copy_text(t.error, sizeof t.error, "Destination is missing or not writable.");
        goto finish;
    }
    if (orbit.sequential_install && !j->archive_ready && j->release.size > j->received) {
        struct statvfs fs;
        uint64_t free_bytes = fstatvfs(dir, &fs) ? 0 : (uint64_t)fs.f_bavail * (fs.f_frsize ? fs.f_frsize : fs.f_bsize);
        uint64_t left = (uint64_t)(j->release.size - j->received);
        if (free_bytes < 16ULL * 1024 * 1024 || free_bytes - 16ULL * 1024 * 1024 < left) {
            copy_text(t.error, sizeof t.error,
                      "Not enough free space on this drive. Free up space, then select Resume.");
            unpacked = 3;
            goto finish;
        }
    }
    struct stat st;
    if (j->archive_ready) {
        /* Downloaded and verified earlier; only the extraction is repeated. */
        int archive = openat(dir, partial, O_RDONLY | O_NOFOLLOW);
        bool intact = archive >= 0 && !fstat(archive, &st) && S_ISREG(st.st_mode) && st.st_size == r->size;
        if (archive >= 0) close(archive);
        if (!intact) {
            copy_text(t.error, sizeof t.error,
                      "The downloaded archive is missing or changed. Delete it and download again.");
            goto finish;
        }
        unpacked = extract_job(j, dir, partial, note, sizeof note, t.error, sizeof t.error);
        done = !unpacked;
        goto finish;
    }
    if (fstatat(dir, j->filename, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        copy_text(t.error, sizeof t.error,
                  "Destination file already exists. It will not be overwritten.");
        goto finish;
    }
    t.fd = openat(dir, partial, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (t.fd < 0 || fstat(t.fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        copy_text(t.error, sizeof t.error, "Cannot open a safe partial file.");
        goto finish;
    }
    /* O_CREAT may have replaced a manually deleted/renamed partial. An empty
     * file has no bytes to resume, even if the queue still has durable cursors.
     * Never infer this from the queue or reset a nonempty file: sparse tails
     * and intact partials must retain their original ranges and identity. */
    if (!st.st_size && (j->segmented || j->received || j->etag[0] || j->modified[0])) {
        pthread_mutex_lock(&orbit.mutex);
        j->received = 0;
        j->segmented = false;
        j->range_count = 0;
        memset(j->range_received, 0, sizeof j->range_received);
        j->etag[0] = j->modified[0] = 0;
        int saved = state_save_locked();
        pthread_mutex_unlock(&orbit.mutex);
        memset(t.live, 0, sizeof t.live);
        if (saved) {
            copy_text(t.error, sizeof t.error, "Could not persist the download ranges.");
            goto finish;
        }
    }
    t.offset = st.st_size;
    int64_t required_length = st.st_size;
    if (j->segmented) {
        t.offset = required_length = 0;
        for (unsigned i = 0; i < j->range_count; i++) {
            t.offset += t.live[i];
            int64_t end = range_boundary(r->size, j->range_count, i) + t.live[i];
            if (t.live[i] && end > required_length) required_length = end;
        }
    }
    if (st.st_size < required_length || st.st_size > r->size || t.offset < 0) {
        copy_text(t.error, sizeof t.error,
                  "Partial file size is invalid. Delete the partial file before retrying.");
        goto finish;
    }
    struct statvfs fs;
    uint64_t disk_remaining = (uint64_t)(r->size - t.offset);
    if (j->segmented && st.st_blocks > 0) {
        uint64_t allocated = (uint64_t)st.st_blocks * 512;
        uint64_t unallocated = allocated >= (uint64_t)r->size ? 0 : (uint64_t)r->size - allocated;
        if (unallocated < disk_remaining)
            disk_remaining = unallocated;
    }
    /* Only the download: room to unpack an archive is checked just before it is unpacked. */
    if (fstatvfs(t.fd, &fs) || (uint64_t)fs.f_bavail * (fs.f_frsize ? fs.f_frsize : fs.f_bsize) <
                                   disk_remaining + 16 * 1024 * 1024) {
        copy_text(t.error, sizeof t.error, "Not enough free space to finish this download.");
        goto finish;
    }
    if (!strcmp(j->delivery, "torbox")) {
        pthread_mutex_lock(&orbit.mutex);
        copy_text(j->delivery_phase, sizeof j->delivery_phase, "Preparing with TorBox");
        pthread_mutex_unlock(&orbit.mutex);
        int prepared = debrid_resolve(j, r->url, sizeof r->url, &t.retry_at, t.error, sizeof t.error);
        if (prepared != 1) { debrid_waiting = prepared == 0; goto finish; }
        pthread_mutex_lock(&orbit.mutex);
        copy_text(j->delivery_phase, sizeof j->delivery_phase, "Downloading via TorBox");
        pthread_mutex_unlock(&orbit.mutex);
    }
    bool viking = guarded(&t);
    if (viking) {
        if (j->force_single && t.offset == 0) {
            /* Sequential fallback from byte 0: skip the Range probe so the server
             * receives a single plain GET with no Range header. */
            t.length = r->size;
            t.etag[0] = 0;
            t.modified[0] = 0;
            probe_no_range = true;
        } else {
            /* Test the saved captured URL with one byte first. No provider page is
             * opened by Resume; expired links get an explicit refresh action. */
            int checked = range_support(&t, NULL, &rc);
            /* A TorBox server that takes no connection at all: ask TorBox again, as
             * a fresh link can name another server. Orbit Zero does the same. */
            for (int tries = 1; checked == -2 && torbox(&t) && tries < TORBOX_SERVER_TRIES; tries++) {
                if (wait_controlled(&t, 3000)) goto finish;
                t.error[0] = 0;
                int prepared = debrid_resolve(j, r->url, sizeof r->url, &t.retry_at, t.error, sizeof t.error);
                if (prepared != 1) { debrid_waiting = prepared == 0; goto finish; }
                checked = range_support(&t, NULL, &rc);
            }
            if (checked == -2 && torbox(&t)) copy_text(t.error, sizeof t.error, TORBOX_UNREACHABLE);
            if (checked == 0 && t.offset == 0 && !j->segmented) {
                probe_no_range = true;
            } else if (checked != 1) {
                if (!t.error[0])
                    copy_text(t.error, sizeof t.error, "Source did not return a valid byte range.");
                goto finish;
            }
        }
    } else {
        c = request(&t);
        if (!c) {
            copy_text(t.error, sizeof t.error, "Could not initialize HTTPS.");
            goto finish;
        }
        curl_easy_setopt(c, CURLOPT_NOBODY, 1L);
        curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
        rc = curl_easy_perform(c);
        curl_easy_cleanup(c);
        c = NULL;
        if (rc != CURLE_OK || t.status != 200) {
            snprintf(t.error, sizeof t.error, "Source check failed (HTTP %ld, %s).", t.status,
                     curl_easy_strerror(rc));
            goto finish;
        }
    }
    if (t.length != r->size) {
        copy_text(t.error, sizeof t.error, "Source size changed. Catalogue needs verification.");
        goto finish;
    }
    bool strong = strong_etag(t.etag);
    if ((t.offset || j->segmented) &&
        ((j->etag[0] && strcmp(j->etag, t.etag)) ||
         (!j->etag[0] && j->modified[0] && strcmp(j->modified, t.modified)) ||
         (!j->etag[0] && !j->modified[0]))) {
        copy_text(
            t.error, sizeof t.error,
            "Source identity cannot be verified for resume. Delete the partial file and retry.");
        goto finish;
    }
    pthread_mutex_lock(&orbit.mutex);
    if (!t.offset) {
        copy_text(j->etag, sizeof j->etag, strong ? t.etag : "");
        copy_text(j->modified, sizeof j->modified, t.modified);
    }
    j->received = t.offset;
    int saved = state_save_locked();
    pthread_mutex_unlock(&orbit.mutex);
    if (saved) {
        copy_text(t.error, sizeof t.error, "Could not persist source identity.");
        goto finish;
    }
    char h[400];
    if (j->etag[0]) {
        snprintf(h, sizeof h, "If-Match: %s", j->etag);
        conditions = curl_slist_append(NULL, h);
    } else if (j->modified[0]) {
        snprintf(h, sizeof h, "If-Unmodified-Since: %s", j->modified);
        conditions = curl_slist_append(NULL, h);
    }
    if ((j->etag[0] || j->modified[0]) && !conditions) {
        copy_text(t.error, sizeof t.error, "Could not prepare source identity check.");
        goto finish;
    }
    bool usb = usb_destination(j), usb_parallel = false;
    bool single_connection = j->force_single || probe_no_range ||
                             (!strcmp(r->source, "1fichier") && strcmp(j->delivery, "torbox"));
    pthread_mutex_lock(&orbit.mutex);
    /* The worker reserves this budget before starting. A later settings change
     * must not let another job overbook connections already in use. */
    unsigned setting = j->transfer_connections ? j->transfer_connections : 1;
    pthread_mutex_unlock(&orbit.mutex);
    t.connections = setting;
    int64_t min_parallel = parallel_min_remaining();
    if (!j->segmented) {
        /* The layout follows the setting when the download starts; a saved
         * partial keeps its own, and the setting only limits its requests. */
        unsigned count = setting;
        bool test_pinned = false;
#ifdef ORBIT_TEST
        const char *connections = getenv("ORBIT_TEST_CONNECTIONS");
        if (connections && !strcmp(connections, "2")) { count = 2; test_pinned = true; }
        else if (connections && !strcmp(connections, "4")) { count = 4; test_pinned = true; }
#endif
        if (!usb && !test_pinned && t.offset == 0 && count > 1 && r->size >= PARALLEL_SUBDIVIDE_MIN) {
            unsigned target = count * 4;
            if (target > PARALLEL_AUTO_MAX_SEGMENTS) target = PARALLEL_AUTO_MAX_SEGMENTS;
            unsigned max_by_size = (unsigned)(r->size / PARALLEL_MIN_SEGMENT);
            if (target > max_by_size) target = max_by_size;
            if (target > ORBIT_MAX_RANGES) target = ORBIT_MAX_RANGES;
            if (target > count) count = target;
        }
        bool parallel = false;
        if (!single_connection && count > 1 && t.offset < range_boundary(r->size, count, 1) &&
            r->size - t.offset >= min_parallel) {
            int supported = viking ? 1 : range_support(&t, conditions, &rc);
            if (supported < 0) goto finish;
            parallel = supported == 1;
        }
        /* Persist the layout before starting the writer or writing any tail.
         * Single-connection downloads also use a durable cursor, not st_size. */
        if (fsync(t.fd)) {
            copy_text(t.error, sizeof t.error, "Could not flush the existing partial file.");
            goto finish;
        }
        t.live[0] = t.offset;
        pthread_mutex_lock(&orbit.mutex);
        j->segmented = true;
        j->range_count = parallel && !usb ? count : 1;
        usb_parallel = parallel && usb;
        j->range_received[0] = t.offset;
        saved = state_save_locked();
        pthread_mutex_unlock(&orbit.mutex);
        if (saved) {
            copy_text(t.error, sizeof t.error, "Could not persist the download ranges.");
            goto finish;
        }
    }
    /* A one-cursor USB job may have used either range windows or a host that
     * ignores ranges. Recheck on resume; do not require a new queue schema. */
    if (!single_connection && usb && !usb_parallel && setting > 1 &&
        t.offset < r->size && r->size - t.offset >= min_parallel) {
        int supported = viking ? 1 : range_support(&t, conditions, &rc);
        if (supported < 0) goto finish;
        usb_parallel = supported == 1;
    }
    if (t.offset < r->size) {
        t.probe = false;
        t.started = seconds();
        t.health = (DownloadHealth){t.started, 0};
        pthread_mutex_lock(&orbit.mutex);
        unsigned wanted = usb && (usb_parallel || j->range_count > 1) ? setting
                          : j->range_count < setting ? j->range_count : setting;
        j->transfer_connections = download_connections(wanted, j->attempts);
        pthread_mutex_unlock(&orbit.mutex);
        t.writer = transfer_writer_start(j, t.fd, t.started, t.error, sizeof t.error);
        if (!t.writer) goto finish;
        if (usb_parallel || j->range_count > 1) {
            rc = usb ? run_usb_ranges(&t, conditions) : run_ranges(&t, conditions);
            if (rc != CURLE_OK || t.error[0]) goto finish;
        } else {
            c = request(&t);
            if (!c) {
                copy_text(t.error, sizeof t.error, "Could not initialize transfer.");
                goto finish;
            }
            for (unsigned r416 = 0;; r416++) {
                if ((j->force_single || probe_no_range) && t.offset == 0)
                    curl_easy_setopt(c, CURLOPT_HTTPHEADER, conditions);
                else
                    set_range(c, t.offset, r->size, conditions);
                rc = curl_easy_perform(c);
                if (rc == CURLE_OK && t.accepted) break;
                if (t.offset > 0 && t.offset < r->size && t.status == 416 && !controlled(&t) && r416 < 3U) {
                    t.offset += t.written;
                    t.written = 0;
                    t.accepted = false;
                    t.error[0] = 0;
                    t.status = 0;
                    if (wait_controlled(&t, (unsigned)(transfer_416_cooldown_secs() * 1000.0))) {
                        rc = CURLE_ABORTED_BY_CALLBACK;
                        break;
                    }
                    continue;
                }
                if (t.status == 416) rc = CURLE_RANGE_ERROR;
                break;
            }
            curl_easy_cleanup(c);
            c = NULL;
            if (rc != CURLE_OK || !t.accepted) {
                if (!t.error[0])
                    snprintf(t.error, sizeof t.error, "Transfer failed (HTTP %ld, %s).", t.status,
                             curl_easy_strerror(rc));
                goto finish;
            }
        }
    }
    if (t.writer) {
        int failed = transfer_writer_finish(t.writer, t.error, sizeof t.error);
        t.writer = NULL;
        if (failed) { rc = CURLE_WRITE_ERROR; goto finish; }
    }
    int64_t durable = 0;
    for (unsigned i = 0; i < j->range_count; i++) durable += j->range_received[i];
    if (fstat(t.fd, &st) || st.st_size != r->size || durable != r->size) {
        copy_text(t.error, sizeof t.error, "Downloaded file size or disk flush failed validation.");
        goto finish;
    }
    pthread_mutex_lock(&orbit.mutex);
    copy_text(j->status, sizeof j->status, "verifying");
    j->speed = 0;
    state_save_locked();
    pthread_mutex_unlock(&orbit.mutex);
    if (!checksum(&t)) {
        copy_text(t.error, sizeof t.error, "Checksum verification failed. Partial file preserved.");
        goto finish;
    }
    if (controlled(&t))
        goto finish;
    if (!storage_matches(j)) {
        copy_text(t.error, sizeof t.error, "Destination disconnected before finalization.");
        goto finish;
    }
    /* Kept packed: the archive is published under its own name like any file. */
    if (r->compression[0] && !j->keep_packed) {
        close(t.fd);
        t.fd = -1;
        pthread_mutex_lock(&orbit.mutex);
        j->archive_ready = true;
        int persisted = state_save_locked();
        pthread_mutex_unlock(&orbit.mutex);
        if (persisted) {
            copy_text(t.error, sizeof t.error, "Could not persist the verified archive.");
            goto finish;
        }
        unpacked = extract_job(j, dir, partial, note, sizeof note, t.error, sizeof t.error);
        done = !unpacked;
        goto finish;
    }
    if (linkat(dir, partial, dir, j->filename, 0)) {
        /* exFAT does not support hard links. Reserve the final path exclusively. */
        if (errno != EPERM && errno != EOPNOTSUPP && errno != ENOSYS) {
            copy_text(t.error, sizeof t.error,
                      "Could not finalize without overwriting an existing file.");
            goto finish;
        }
        /* O_EXCL reserves the name; remove only our reservation if rename fails. */
        int reserve = openat(dir, j->filename, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (reserve < 0) {
            copy_text(t.error, sizeof t.error, "Destination filename is already in use.");
            goto finish;
        }
        close(reserve);
        if (renameat(dir, partial, dir, j->filename)) {
            unlinkat(dir, j->filename, 0);
            copy_text(t.error, sizeof t.error, "Could not finalize the completed file.");
            goto finish;
        }
    } else
        unlinkat(dir, partial, 0);
    fsync(dir);
    done = true;
finish:
    if (c)
        curl_easy_cleanup(c);
    curl_slist_free_all(conditions);
    if (t.writer) {
        if (transfer_writer_finish(t.writer, t.error, sizeof t.error)) {
            rc = CURLE_WRITE_ERROR;
            t.status = 0; /* A disk failure must not inherit a sibling's HTTP retry. */
            writer_failed = true;
        }
        t.writer = NULL;
    }
    if (!done && !writer_failed && !debrid_waiting && unpacked != 3 &&
        !atomic_load(&j->cancel) && !atomic_load(&j->pause) && !atomic_load(&orbit.stop) &&
        !j->range_fallback_used && (t.status == 416 || rc == CURLE_RANGE_ERROR) &&
        t.fd >= 0 && ftruncate(t.fd, 0) == 0 && fsync(t.fd) == 0) {
        fallback_ready = true;
    }
    if (t.fd >= 0) {
        if (!j->segmented) fsync(t.fd);
        struct stat actual;
        if (!j->segmented && !fstat(t.fd, &actual)) {
            pthread_mutex_lock(&orbit.mutex);
            j->received = actual.st_size;
            pthread_mutex_unlock(&orbit.mutex);
        }
        close(t.fd);
    }
    /* Archive.org refuses a login-only file, and one it has taken down, with
     * 401 or 403. Say which and what to do, not an HTTP code. */
    if (!done && (t.status == 401 || t.status == 403) && !torbox(&t) && !strcmp(r->source, "archive")) {
        pthread_mutex_lock(&orbit.mutex);
        bool stopping = j->cancel || j->pause || orbit.stop;
        pthread_mutex_unlock(&orbit.mutex);
        if (!stopping) archive_account_refusal(r->url, t.error, sizeof t.error);
    }
    pthread_mutex_lock(&orbit.mutex);
    if (!done && !writer_failed && !fallback_ready && (t.status == 200 || t.status == 206) &&
        !j->etag[0] && !j->modified[0] && (strong_etag(t.etag) || t.modified[0])) {
        copy_text(j->etag, sizeof j->etag, strong_etag(t.etag) ? t.etag : "");
        copy_text(j->modified, sizeof j->modified, t.modified);
    }
    j->speed = 0;
    /* The TorBox progress watch lasts only while the job keeps waiting. */
    if (!debrid_waiting || j->cancel || j->pause || orbit.stop) j->debrid_watch = 0;
    if (t.status == 429 || t.status == 503) {
        time_t until = time(NULL) + orbit.download_policy.delay;
        if (t.retry_at > until) until = t.retry_at;
        if (until > orbit.source_retry_at[retry_source(j)]) orbit.source_retry_at[retry_source(j)] = until;
    }
    if (done) {
        OPENSSL_cleanse(j->resolved_url, sizeof j->resolved_url);
        copy_text(j->status, sizeof j->status, "complete");
        copy_text(j->verification, sizeof j->verification, r->sha256[0] ? "sha256" : "size");
        copy_text(j->error, sizeof j->error, note);
    } else if (j->cancel) {
        OPENSSL_cleanse(j->resolved_url, sizeof j->resolved_url);
        copy_text(j->status, sizeof j->status, "cancelled");
        j->error[0] = 0;
        if (j->remove)
            job_delete_partial_locked(j, j->error, sizeof j->error);
    } else if (j->pause || orbit.stop) {
        copy_text(j->status, sizeof j->status, "paused");
        copy_text(j->error, sizeof j->error,
                  source_enabled_locked(r)
                      ? ""
                      : "Source disabled. Enable it in Sources before resuming.");
    } else if (unpacked == 3) {
        /* No room to unpack: it waits, paused, until the user frees space and resumes. */
        copy_text(j->status, sizeof j->status, "paused");
        copy_text(j->error, sizeof j->error, t.error);
    } else if (debrid_waiting) {
        copy_text(j->status, sizeof j->status, "queued");
        j->retry_at = t.retry_at; j->error[0] = 0;
    } else if (fallback_ready) {
        j->force_single = true;
        j->range_fallback_used = true;
        j->received = 0;
        j->segmented = false;
        j->range_count = 0;
        memset(j->range_received, 0, sizeof j->range_received);
        j->etag[0] = 0;
        j->modified[0] = 0;
        j->transfer_connections = 1;
        j->retry_at = time(NULL);
        copy_text(j->status, sizeof j->status, "retrying");
        copy_text(j->error, sizeof j->error,
                  "Server rejected byte ranges; retrying with 1 sequential connection.");
        j->retry_worker = true;
    } else if ((retryable(t.status, rc) || (torbox(&t) && (t.status == 401 || t.status == 403 || t.status == 410)) ||
                (t.stalled && rc != CURLE_WRITE_ERROR)) &&
               j->attempts < orbit.download_policy.retries &&
               (!j->received || j->etag[0] || j->modified[0])) {
        j->attempts++;
        time_t fallback = time(NULL) + orbit.download_policy.delay;
        j->retry_at = t.retry_at > fallback ? t.retry_at : fallback;
        copy_text(j->status, sizeof j->status, "retrying");
        copy_text(j->error, sizeof j->error, t.error);
        /* A short hiccup must not swap games. Long provider cooldowns still
         * release the slot so an unrelated source can make progress. */
        j->retry_worker = j->retry_at <= time(NULL) + 30 &&
                          orbit.source_retry_at[retry_source(j)] <= time(NULL) + 30;
    } else {
        copy_text(j->status, sizeof j->status, "error");
        copy_text(j->error, sizeof j->error, t.error[0] ? t.error : "Transfer interrupted.");
    }
    orbit_trace("transfer end: %s, saving", j->status);
    state_save_locked();
    orbit_trace("transfer end: saved");
    if (done) { power_download_completed(); packages_completed(j, j->id, j->output[0] ? j->output : j->filename, true); }
    orbit_trace("transfer end: handed to installer");
    diagnostics_event_locked("transfer-end", j, t.status, (int)rc);
    if (fallback_ready)
        diagnostics_event_locked("range-fallback-single", j, t.status, (int)rc);
    char notice[512] = ""; /* a DLC title is "base · title · DLC", as in packages.c */
    if ((done || !strcmp(j->status, "error")) &&
        notify_wanted_locked(done ? NOTIFY_DOWNLOAD_FINISHED : NOTIFY_DOWNLOAD_FAILED))
        release_download_title(&j->release, notice, sizeof notice);
    bool job_errored = !strcmp(j->status, "error");
    pthread_cond_broadcast(&orbit.changed);
    pthread_mutex_unlock(&orbit.mutex);
    if (job_errored)
        (void)diagnostics_usb_export_error("transfer", "job-error",
                                           rc ? (int)rc : (int)t.status, false);
    if (*notice) notify_download(notice, done);
    orbit_trace("transfer end: done");
    if (dir >= 0)
        close(dir);
    OPENSSL_cleanse(resolved.url, sizeof resolved.url);
    forget_storage(&t);
}
/* Called with the queue lock held. The saved range layout never changes. */
static unsigned connection_budget(const Job *j, unsigned reserved) {
    if (j->force_single) return 1;
    unsigned setting = orbit.download_connections ? orbit.download_connections : ORBIT_DEFAULT_CONNECTIONS;
    unsigned max_active = orbit.sequential_install ? 1 : (orbit.concurrent_downloads ? orbit.concurrent_downloads : 1);
    unsigned share = ORBIT_MAX_RANGES / max_active;
    if (setting > share) setting = share ? share : 1;
    if (!strcmp(j->delivery, "torbox") && setting > 8) setting = 8;
    const char *budget_url = j->resolved_url[0] ? j->resolved_url : j->release.url;
    char host[128] = "";
    link_host(budget_url, host, sizeof host);
    setting = host_rate_limit_cap(host, setting);
    if (reserved >= ORBIT_MAX_RANGES) return 1;
    if (setting > ORBIT_MAX_RANGES - reserved) setting = ORBIT_MAX_RANGES - reserved;
    return setting;
}
static void run_with_short_retries(Job *j) {
    for (;;) {
        run_job(j);
        pthread_mutex_lock(&orbit.mutex);
        while (j->retry_worker && !j->pause && !j->cancel && !orbit.stop &&
               j->attempts <= orbit.download_policy.retries) {
            time_t now = time(NULL), until = j->retry_at;
            if (orbit.source_retry_at[retry_source(j)] > until) until = orbit.source_retry_at[retry_source(j)];
            if (until > now + 30) { j->retry_worker = false; break; }
            if (now >= until) break;
            struct timespec deadline = {.tv_sec = now + 1};
            pthread_cond_timedwait(&orbit.changed, &orbit.mutex, &deadline);
        }
        if (!j->retry_worker) {
            pthread_cond_broadcast(&orbit.changed);
            pthread_mutex_unlock(&orbit.mutex);
            break;
        }
        j->retry_worker = false;
        if (j->attempts > orbit.download_policy.retries && !j->pause && !j->cancel && !orbit.stop) {
            copy_text(j->status, sizeof j->status, "error");
            state_save_locked();
            pthread_cond_broadcast(&orbit.changed);
            pthread_mutex_unlock(&orbit.mutex);
            (void)diagnostics_usb_export_error("transfer", "retries-exhausted", (int)j->attempts, false);
            break;
        }
        unsigned reserved = 0;
        for (size_t i = 0; i < orbit.job_count; i++)
            if (&orbit.jobs[i] != j && job_active(&orbit.jobs[i]))
                reserved += orbit.jobs[i].transfer_connections ? orbit.jobs[i].transfer_connections : 1;
        j->transfer_connections = connection_budget(j, reserved);
        copy_text(j->status, sizeof j->status, "downloading");
        j->error[0] = 0; /* The failure that caused this retry is over. */
        /* run_job handles pause/cancel, including delete-partial, before I/O. */
        pthread_mutex_unlock(&orbit.mutex);
    }
}
static int job_install_tier(const Job *j) {
    if (j->release.update_version[0]) return 1;
    if (j->release.addon_id[0]) {
        int t = orbit_install_tier(j->filename);
        if (t == 2) t = orbit_install_tier(j->release.title);
        return t < 2 ? 2 : t;
    }
    int t = orbit_install_tier(j->filename);
    if (t == 2 && j->release.title[0]) t = orbit_install_tier(j->release.title);
    if (t == 2 && !strcmp(j->release.source, "link") && j->release.url[0]) {
        const char *q = strpbrk(j->release.url, "?#");
        size_t len = q ? (size_t)(q - j->release.url) : strlen(j->release.url);
        char tmp[256];
        if (len >= sizeof tmp) {
            memcpy(tmp, j->release.url + len - (sizeof tmp - 1), sizeof tmp - 1);
            tmp[sizeof tmp - 1] = 0;
        } else {
            memcpy(tmp, j->release.url, len);
            tmp[len] = 0;
        }
        t = orbit_install_tier(tmp);
    }
    return t;
}
/* A job the worker gives up on before it starts; its notice is sent after unlocking. */
static void fail_waiting_locked(Job *j, char (*notices)[512], size_t *count) {
    copy_text(j->status, sizeof j->status, "error");
    if (notify_wanted_locked(NOTIFY_DOWNLOAD_FAILED) && *count < 4)
        release_download_title(&j->release, notices[(*count)++], sizeof notices[0]);
}
void *download_worker(void *unused) {
    (void)unused;
    for (;;) {
        char notices[4][512];
        size_t notice_count = 0;
        pthread_mutex_lock(&orbit.mutex);
        if (orbit.stop) {
            pthread_mutex_unlock(&orbit.mutex);
            break;
        }
        Job *next = NULL;
        time_t now = time(NULL);
        unsigned active = 0, reserved = 0;
        bool stream_active = false;
        for (size_t i = 0; i < orbit.job_count; i++)
            if (job_active(&orbit.jobs[i])) {
                active++;
                reserved += orbit.jobs[i].transfer_connections ? orbit.jobs[i].transfer_connections : 1;
                if (!strcmp(orbit.jobs[i].delivery, "stream")) stream_active = true;
            }
        /* Copies, Files actions and transfers hold their space and paths, so downloads start
         * beside them; only one whose names a running operation uses waits for it. */
        unsigned max_active = orbit.sequential_install ? 1 : orbit.concurrent_downloads;
        if (active < max_active && reserved < ORBIT_MAX_RANGES && !orbit.state_failed &&
            (!orbit.sequential_install || !packages_any_pending()))
            for (size_t i = 0; i < orbit.job_count; i++) {
                Job *j = &orbit.jobs[i];
                if (j->retry_worker || storage_hold_conflict_locked(j)) continue;
                if (!strcmp(j->status, "retrying") && j->attempts > orbit.download_policy.retries) {
                    fail_waiting_locked(j, notices, &notice_count);
                    j->retry_at = 0;
                    state_save_locked();
                    continue;
                }
                if (now < orbit.source_retry_at[retry_source(j)]) continue;
                if ((!strcmp(j->status, "queued") && now >= j->retry_at) ||
                    (!strcmp(j->status, "retrying") && now >= j->retry_at)) {
                    if (!source_enabled_locked(&j->release)) {
                        copy_text(j->status, sizeof j->status, "paused");
                        copy_text(j->error, sizeof j->error,
                                  "Source disabled. Enable it in Sources before resuming.");
                        state_save_locked();
                        continue;
                    }
                    bool stream = !strcmp(j->delivery, "stream");
                    if (stream && j->install_after[0]) {
                        const Job *prior = job_find(j->install_after);
                        if (prior) {
                            if (!strcmp(prior->status, "error") || !strcmp(prior->status, "cancelled")) {
                                fail_waiting_locked(j, notices, &notice_count);
                                j->delivery_phase[0] = 0;
                                copy_text(j->error, sizeof j->error,
                                          "The previous package did not finish installing. Install it first, then retry.");
                                state_save_locked();
                                continue;
                            }
                            if (strcmp(prior->status, "complete")) continue;
                        }
                    }
                    if (stream && (stream_active || packages_any_pending())) continue;
                    if (orbit.sequential_install && j->install_after[0]) {
                        const Job *prior = job_find(j->install_after);
                        if (prior && strcmp(prior->status, "complete") && strcmp(prior->status, "cancelled") &&
                            strcmp(prior->status, "error") && strcmp(prior->status, "paused"))
                            continue;
                    }
                    /* Saved queues from older builds may contain colliding names.
                     * Never let a second worker share a partial or final path. */
                    bool conflict = false;
                    for (size_t k = 0; k < orbit.job_count; k++) {
                        Job *other = &orbit.jobs[k];
                        if (other != j && other->id[0] && strcmp(other->status, "complete") &&
                            strcmp(other->status, "cancelled") && job_paths_overlap(j, other)) {
                            conflict = true;
                            break;
                        }
                    }
                    if (conflict) {
                        fail_waiting_locked(j, notices, &notice_count);
                        copy_text(j->error, sizeof j->error,
                                  "Another download uses this filename on that drive. Open Downloads to manage it.");
                        state_save_locked();
                    } else if (!next) {
                        next = j;
                    } else if (orbit.sequential_install) {
                        unsigned jg = job_group_order_locked(j), ng = job_group_order_locked(next);
                        if (jg < ng) next = j;
                        else if (jg == ng) {
                            int jt = job_install_tier(j), nt = job_install_tier(next);
                            if (jt < nt || (jt == nt && j->order < next->order)) next = j;
                        }
                    } else if (j->order < next->order) next = j;
                }
            }
        bool acquired_stream = false;
        if (next && !strcmp(next->delivery, "stream")) {
            acquired_stream = packages_try_acquire_stream();
            if (!acquired_stream) next = NULL;
        }
        if (next) {
            unsigned budget = connection_budget(next, reserved);
            if (acquired_stream) {
                if (budget > 8) budget = 8;
                if (!strcmp(next->release.source, "1fichier")) budget = 1;
            }
            next->transfer_connections = budget;
            copy_text(next->status, sizeof next->status, "downloading");
            next->error[0] = 0;
            if (state_save_locked()) {
                if (acquired_stream) packages_release_stream();
                copy_text(next->status, sizeof next->status, "error");
                copy_text(next->error, sizeof next->error, "Could not persist the download start.");
                pthread_mutex_unlock(&orbit.mutex);
                (void)diagnostics_usb_export_error("transfer", "state-save-failed", -1, false);
                for (size_t i = 0; i < notice_count; i++) notify_download(notices[i], false);
                continue;
            }
            diagnostics_event_locked("transfer-start", next, 0, 0);
            pthread_mutex_unlock(&orbit.mutex);
            for (size_t i = 0; i < notice_count; i++) notify_download(notices[i], false);
            run_with_short_retries(next);
        } else {
            struct timespec deadline = {.tv_sec = now + 1, .tv_nsec = 0};
            if (!notice_count) pthread_cond_timedwait(&orbit.changed, &orbit.mutex, &deadline);
            pthread_mutex_unlock(&orbit.mutex);
            for (size_t i = 0; i < notice_count; i++) notify_download(notices[i], false);
        }
    }
    return NULL;
}
