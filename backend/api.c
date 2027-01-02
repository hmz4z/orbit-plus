#include "assets.h"
#include "orbit.h"
#include "game_updates.h"
#include "bundle.h"
#include "packages.h"
#include "pkg_stream.h"
#include "archive_account.h"
#include "viking_pass.h"
#include "ntfy.h"
#include "debrid.h"
#include "receive.h"
#include "zero_probe.h"
#include "zero_companion.h"
#include "firmware.h"
#include "files.h"
#include "support.h"
#include "announcements.h"
#include "power.h"
#include "history.h"
#include "zero_link.h"
#include "links.h"
#include "space.h"
#include "custom_sources.h"
#include "game_languages.h"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <microhttpd.h>
#include <netinet/in.h>
#include <poll.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>
#ifdef ORBIT_TEST
#define ORBIT_PLATFORM "fixture"
#else
#define ORBIT_PLATFORM (orbit.desktop ? "desktop" : "ps4")
#endif
static struct MHD_Daemon *daemon_handle;
static int daemon_listen_fd = -1;
static pthread_t api_thread;
static atomic_bool api_stopping;
static bool api_thread_started;
static unsigned large_requests;
static atomic_int listener_receive_buffer;
typedef struct {
    unsigned char *body;
    size_t length, limit;
    bool too_large, large;
} Request;
static enum MHD_Result respond_encoded_mode(struct MHD_Connection *c, unsigned code, char *body, size_t n,
                                            const char *mime, bool gzip, enum MHD_ResponseMemoryMode mode) {
    struct MHD_Response *r =
        MHD_create_response_from_buffer(n, (void *)body, mode);
    if (!r) {
        if (mode == MHD_RESPMEM_MUST_FREE) free(body);
        return MHD_NO;
    }
    MHD_add_response_header(r, "Content-Type", mime);
    MHD_add_response_header(r, "X-Content-Type-Options", "nosniff");
    MHD_add_response_header(r, "Referrer-Policy", "no-referrer");
    MHD_add_response_header(r, "Cache-Control", "no-store");
    if (gzip) MHD_add_response_header(r, "Content-Encoding", "gzip");
    MHD_add_response_header(r, "Vary", "Accept-Encoding");
    MHD_add_response_header(r, "Content-Security-Policy",
                            "default-src 'self'; img-src 'self' https: blob:; style-src 'self' "
                            "'unsafe-inline'; script-src 'self' " ORBIT_SCRIPT_CSP "; "
                            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
    enum MHD_Result rc = MHD_queue_response(c, code, r);
    MHD_destroy_response(r);
    return rc;
}
static enum MHD_Result respond_encoded(struct MHD_Connection *c, unsigned code, const char *body, size_t n,
                                       const char *mime, bool gzip) {
    return respond_encoded_mode(c, code, (char *)body, n, mime, gzip, MHD_RESPMEM_MUST_COPY);
}
static enum MHD_Result respond(struct MHD_Connection *c, unsigned code, const char *body, size_t n,
                               const char *mime) {
    return respond_encoded(c, code, body, n, mime, false);
}
static bool client_accepts_gzip(struct MHD_Connection *c) {
    const char *accept = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Accept-Encoding");
    /* Standard browser headers need no decode. Explicit quality values take the
     * conservative uncompressed path, including gzip;q=0. */
    for (const char *p = accept; p && *p;) {
        while (*p == ',' || *p == ' ' || *p == '\t') ++p;
        const char *end = strchr(p, ',');
        if (!end) end = p + strlen(p);
        const char *trim = end;
        while (trim > p && (trim[-1] == ' ' || trim[-1] == '\t')) --trim;
        if (trim - p == 4 && !strncasecmp(p, "gzip", 4)) return true;
        p = *end ? end + 1 : NULL;
    }
    return false;
}
static unsigned char *gzip_inflate_buf(const unsigned char *gz, size_t gz_size, size_t raw_size) {
    unsigned char *raw = malloc(raw_size + 1);
    if (!raw) return NULL;
    z_stream stream = {0};
    stream.next_in = (Bytef *)gz; stream.avail_in = (uInt)gz_size;
    stream.next_out = raw; stream.avail_out = (uInt)raw_size;
    int rc = inflateInit2(&stream, 15 + 16);
    bool ok = false;
    if (rc == Z_OK) {
        ok = inflate(&stream, Z_FINISH) == Z_STREAM_END && stream.total_out == raw_size;
        inflateEnd(&stream);
    }
    if (!ok) {
        free(raw);
        return NULL;
    }
    raw[raw_size] = 0;
    return raw;
}
static bool gzip_compress_buf(const char *raw, size_t raw_size, unsigned char **out, size_t *out_size) {
    *out = NULL;
    *out_size = 0;
    if (raw_size > (size_t)UINT_MAX) return false;
    z_stream stream = {0};
    if (deflateInit2(&stream, 3, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return false;
    uLong bound = deflateBound(&stream, (uLong)raw_size) + 32;
    unsigned char *buf = malloc((size_t)bound);
    if (!buf) {
        deflateEnd(&stream);
        return false;
    }
    stream.next_in = (Bytef *)raw;
    stream.avail_in = (uInt)raw_size;
    stream.next_out = buf;
    stream.avail_out = (uInt)bound;
    int rc = deflate(&stream, Z_FINISH);
    size_t produced = (size_t)stream.total_out;
    deflateEnd(&stream);
    if (rc != Z_STREAM_END) {
        free(buf);
        return false;
    }
    unsigned char *tight = realloc(buf, produced ? produced : 1);
    *out = tight ? tight : buf;
    *out_size = produced;
    return true;
}
enum {
    CACHE_CATALOG = 0,
    CACHE_CUSTOM_CATALOG = 1,
    CACHE_ADDONS = 2,
    CACHE_GAME_UPDATES = 3,
    CACHE_SLOTS = 4
};
typedef struct {
    unsigned catalog_rev;
    unsigned catalog_gen;
    unsigned custom_rev;
    unsigned sources_enabled;
    unsigned notice_version;
    bool acknowledged;
    bool custom_sources_only;
    uint32_t firmware;
} CatalogCacheKey;
typedef struct {
    CatalogCacheKey key;
    unsigned char *gz_data;
    size_t gz_size;
    size_t raw_size;
    bool valid;
} CatalogCache;
static CatalogCache catalog_caches[CACHE_SLOTS];
static CatalogCacheKey catalog_cache_key_now(void) {
    CatalogCacheKey k = {0};
    pthread_mutex_lock(&orbit.mutex);
    k.catalog_rev = orbit.catalog_revision;
    k.catalog_gen = orbit.catalog_generation;
    k.custom_rev = orbit.custom_sources_revision;
    k.sources_enabled = orbit.sources.enabled;
    k.notice_version = orbit.sources.notice_version;
    k.acknowledged = orbit.sources.acknowledged_at > 0;
    k.custom_sources_only = orbit.custom_sources_only;
    k.firmware = orbit.firmware;
    pthread_mutex_unlock(&orbit.mutex);
    return k;
}
static bool catalog_cache_key_eq(const CatalogCacheKey *a, const CatalogCacheKey *b) {
    return a->catalog_rev == b->catalog_rev &&
           a->catalog_gen == b->catalog_gen &&
           a->custom_rev == b->custom_rev &&
           a->sources_enabled == b->sources_enabled &&
           a->notice_version == b->notice_version &&
           a->acknowledged == b->acknowledged &&
           a->custom_sources_only == b->custom_sources_only &&
           a->firmware == b->firmware;
}
static void catalog_cache_clear(void) {
    for (unsigned i = 0; i < CACHE_SLOTS; i++) {
        free(catalog_caches[i].gz_data);
        memset(&catalog_caches[i], 0, sizeof catalog_caches[i]);
    }
}
static int cmp_release_ptr_id(const void *pa, const void *pb) {
    const Release *a = *(const Release *const *)pa;
    const Release *b = *(const Release *const *)pb;
    return strcmp(a->id, b->id);
}
static const Release *find_release_sorted(const Release *const *sorted, size_t n, const char *id) {
    if (!sorted || !n || !id || !*id) return NULL;
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = strcmp(sorted[mid]->id, id);
        if (c < 0) lo = mid + 1;
        else if (c > 0) hi = mid;
        else return sorted[mid];
    }
    return NULL;
}
static char *build_catalog_array_json(bool addons, size_t *out_len) {
    cJSON *a = cJSON_CreateArray(), *x;
    if (!a) return NULL;
    pthread_mutex_lock(&orbit.mutex);
    if (!orbit.custom_sources_only) {
        size_t rc = orbit.release_count;
        const Release **idx = rc ? malloc(rc * sizeof *idx) : NULL;
        if (idx) {
            for (size_t i = 0; i < rc; i++) idx[i] = &orbit.releases[i];
            if (rc > 1) qsort(idx, rc, sizeof *idx, cmp_release_ptr_id);
        }
        cJSON_ArrayForEach(x, (addons ? orbit.addons : orbit.catalog)) {
            const char *rid = json_text(x, "id");
            const Release *release = idx ? find_release_sorted(idx, rc, rid) : release_find(rid);
            if (!release_visible_on_console(release) || !source_enabled_locked(release))
                continue;
            cJSON *entry = cJSON_Duplicate(x, true);
            cJSON_DeleteItemFromObjectCaseSensitive(entry, "url");
            cJSON_DeleteItemFromObjectCaseSensitive(entry, "browserUrl");
            cJSON_AddBoolToObject(entry, "browserAvailable", provider_browser_supported(release));
            cJSON_AddBoolToObject(entry, "directAvailable", provider_url_supported(release));
            firmware_describe(entry, orbit.firmware);
            cJSON_AddItemToArray(a, entry);
        }
        free(idx);
    }
    pthread_mutex_unlock(&orbit.mutex);
    char *s = cJSON_PrintUnformatted(a);
    cJSON_Delete(a);
    if (s && out_len) *out_len = strlen(s);
    return s;
}
static char *build_catalog_json(size_t *out_len) { return build_catalog_array_json(false, out_len); }
static char *build_addons_json(size_t *out_len) { return build_catalog_array_json(true, out_len); }
static char *build_game_updates_json(size_t *out_len) {
    cJSON *a = game_updates_json();
    if (!a) return NULL;
    char *s = cJSON_PrintUnformatted(a);
    cJSON_Delete(a);
    if (s && out_len) *out_len = strlen(s);
    return s;
}
static enum MHD_Result serve_cached_json(struct MHD_Connection *c, unsigned slot_id,
                                         char *(*builder)(size_t *)) {
    CatalogCache *slot = &catalog_caches[slot_id];
    CatalogCacheKey key = catalog_cache_key_now();
    bool want_gz = client_accepts_gzip(c);
    if (slot->valid && catalog_cache_key_eq(&slot->key, &key)) {
        if (want_gz)
            return respond_encoded(c, 200, (const char *)slot->gz_data, slot->gz_size,
                                   "application/json", true);
        unsigned char *raw = gzip_inflate_buf(slot->gz_data, slot->gz_size, slot->raw_size);
        if (raw)
            return respond_encoded_mode(c, 200, (char *)raw, slot->raw_size,
                                        "application/json", false, MHD_RESPMEM_MUST_FREE);
    }
    size_t raw_len = 0;
    char *raw = builder(&raw_len);
    if (!raw) return respond(c, 503, "{\"error\":\"Out of memory reading catalogue.\"}", 44, "application/json");
    CatalogCacheKey after = catalog_cache_key_now();
    bool same_key = catalog_cache_key_eq(&key, &after);
    unsigned char *gz = NULL;
    size_t gz_len = 0;
    if (gzip_compress_buf(raw, raw_len, &gz, &gz_len)) {
        if (same_key) {
            free(slot->gz_data);
            slot->gz_data = gz;
            slot->gz_size = gz_len;
            slot->raw_size = raw_len;
            slot->key = after;
            slot->valid = true;
            if (want_gz) {
                free(raw);
                return respond_encoded(c, 200, (const char *)slot->gz_data, slot->gz_size,
                                       "application/json", true);
            }
        } else {
            free(slot->gz_data);
            memset(slot, 0, sizeof *slot);
            if (want_gz) {
                free(raw);
                return respond_encoded_mode(c, 200, (char *)gz, gz_len,
                                            "application/json", true, MHD_RESPMEM_MUST_FREE);
            }
            free(gz);
        }
    }
    return respond_encoded_mode(c, 200, raw, raw_len, "application/json", false, MHD_RESPMEM_MUST_FREE);
}
static enum MHD_Result asset_response(struct MHD_Connection *c, const struct orbit_asset *asset) {
    if (!asset->gzip) return respond(c, 200, (const char *)asset->data, asset->size, asset->mime);
    if (client_accepts_gzip(c))
        return respond_encoded(c, 200, (const char *)asset->data, asset->size, asset->mime, true);
    unsigned char *raw = gzip_inflate_buf(asset->data, asset->size, asset->raw_size);
    if (!raw) return respond(c, 503, "Asset unavailable", 17, "text/plain");
    return respond_encoded_mode(c, 200, (char *)raw, asset->raw_size, asset->mime, false, MHD_RESPMEM_MUST_FREE);
}
static enum MHD_Result json_response(struct MHD_Connection *c, unsigned code, cJSON *o) {
    char *s = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!s)
        return MHD_NO;
    enum MHD_Result rc = respond(c, code, s, strlen(s), "application/json");
    free(s);
    return rc;
}
static enum MHD_Result error(struct MHD_Connection *c, unsigned code, const char *message) {
    if (code >= 500)
        (void)diagnostics_usb_export_error("api", "http-5xx", (int)code, false);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "error", message);
    return json_response(c, code, o);
}
/* Only literals and names in local-use namespaces. Accepting every hostname
 * would let an internet origin reach the console through DNS rebinding. No DNS
 * lookup (or user-controlled outbound request) is needed to validate a Host. */
static bool local_host(const char *host) {
    if (!host || !*host || strlen(host) > 260)
        return false;
    char h[261];
    copy_text(h, sizeof h, host);
    char *p = strchr(h, ':');
    if (p) {
        *p++ = 0;
        unsigned port = 0;
        if (!*p) return false;
        for (; *p; p++) {
            if (*p < '0' || *p > '9' || port > 6553) return false;
            port = port * 10 + (unsigned)(*p - '0');
        }
        if (port != (unsigned)orbit.port) return false;
    }
    size_t length = strlen(h);
    if (!length || length > 253) return false;
    if (h[length - 1] == '.') h[--length] = 0;
    if (!length) return false;
    size_t label = 0;
    for (size_t i = 0; i < length; i++) {
        char ch = h[i];
        if (ch >= 'A' && ch <= 'Z') h[i] = ch = (char)(ch - 'A' + 'a');
        if (ch == '.') {
            if (!label || h[i - 1] == '-') return false;
            label = 0;
        } else {
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') ||
                (!label && ch == '-') || ++label > 63) return false;
        }
    }
    if (!label || h[length - 1] == '-') return false;
    if (!strcmp(h, "localhost"))
        return true;
    struct in_addr a;
    if (inet_pton(AF_INET, h, &a) == 1) return true;
    static const char *suffixes[] = {".home.arpa", ".local", ".localhost"};
    for (size_t i = 0; i < sizeof suffixes / sizeof suffixes[0]; i++) {
        size_t n = strlen(suffixes[i]);
        if (length > n && !strcmp(h + length - n, suffixes[i])) return true;
    }
    return false;
}
static bool local_peer(struct MHD_Connection *c) {
    const union MHD_ConnectionInfo *i =
        MHD_get_connection_info(c, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
    if (!i || !i->client_addr || i->client_addr->sa_family != AF_INET)
        return false;
    const struct sockaddr_in *a = (const struct sockaddr_in *)i->client_addr;
    return (ntohl(a->sin_addr.s_addr) >> 24) == 127;
}
static bool authorized(struct MHD_Connection *c) {
    const char *h = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Authorization");
    if (!h || strncmp(h, "Bearer ", 7) || strlen(h + 7) != 64)
        return false;
    bool yes = false;
    pthread_mutex_lock(&orbit.mutex);
    const time_t now = time(NULL);
    for (size_t i = 0; i < orbit.token_count; i++)
        if (CRYPTO_memcmp(h + 7, orbit.tokens[i], 64) == 0) {
            yes = true;
            /* Saved at most hourly per device; a new pairing replaces the
             * one unused for longest when every slot is taken. */
            if (now - orbit.token_used[i] >= 3600 || now < orbit.token_used[i]) {
                orbit.token_used[i] = now;
                (void)state_save_locked();
            }
        }
    pthread_mutex_unlock(&orbit.mutex);
    return yes;
}
/* The console's LAN address for the TV app and startup notification: the
 * source address the default route would use. Connecting a UDP socket sends nothing, and
 * 192.0.2.1 (TEST-NET-1) is never contacted. Empty without a route. */
void orbit_lan_address(char *out, size_t cap) {
    out[0] = 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return;
    struct sockaddr_in peer = {0}, self = {0};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(53);
    inet_pton(AF_INET, "192.0.2.1", &peer.sin_addr);
    socklen_t length = sizeof self;
    if (!connect(fd, (const struct sockaddr *)&peer, sizeof peer) &&
        !getsockname(fd, (struct sockaddr *)&self, &length) && self.sin_family == AF_INET &&
        self.sin_addr.s_addr != 0 && (ntohl(self.sin_addr.s_addr) >> 24) != 127 &&
        !inet_ntop(AF_INET, &self.sin_addr, out, (socklen_t)cap))
        out[0] = 0;
    close(fd);
}
static cJSON *storage_json(void) {
    Storage s[ORBIT_MAX_STORAGE];
    size_t n = storage_list(s);
    cJSON *a = cJSON_CreateArray();
    pthread_mutex_lock(&orbit.mutex);
    for (size_t i = 0; i < n; i++) {
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "id", s[i].id);
        cJSON_AddStringToObject(o, "label", s[i].label);
        char path[540];
        snprintf(path, sizeof path, "%s/homebrew", s[i].root);
        cJSON_AddStringToObject(o, "path", path);
        cJSON_AddNumberToObject(o, "freeBytes", (double)s[i].free_bytes);
        cJSON_AddNumberToObject(o, "totalBytes", (double)s[i].total_bytes);
        uint64_t pending = storage_pending_locked(&s[i], NULL);
        cJSON_AddNumberToObject(o, "pendingBytes", (double)pending);
        cJSON_AddNumberToObject(o, "projectedFreeBytes", (double)s[i].free_bytes - (double)pending);
        cJSON_AddBoolToObject(o, "external", s[i].external);
        cJSON_AddItemToArray(a, o);
    }
    pthread_mutex_unlock(&orbit.mutex);
    return a;
}
/* Files' download links: the ticket is the authority (a browser's download can't
 * send the pairing token). One file, whole or one byte range, never cached. */
typedef struct { int fd; uint64_t start, length; } FileResponse;
static ssize_t file_response_read(void *cls, uint64_t pos, char *buffer, size_t max) {
    FileResponse *file = cls;
    if (pos >= file->length) return MHD_CONTENT_READER_END_OF_STREAM;
    if (max > file->length - pos) max = (size_t)(file->length - pos);
    ssize_t count;
    do count = pread(file->fd, buffer, max, (off_t)(file->start + pos));
    while (count < 0 && errno == EINTR);
    return count > 0 ? count : MHD_CONTENT_READER_END_WITH_ERROR;
}
static void file_response_close(void *cls) {
    FileResponse *file = cls;
    close(file->fd);
    free(file);
}
static enum MHD_Result file_download(struct MHD_Connection *c, const char *rest) {
    const char *slash = strchr(rest, '/');
    size_t n = slash ? (size_t)(slash - rest) : strlen(rest);
    char ticket[33] = {0}, name[256], e[256] = {0};
    if (n != 32 || strspn(rest, "0123456789abcdef") < 32)
        return error(c, 404, "This link has expired. Save the file again from Files.");
    memcpy(ticket, rest, 32);
    int fd = -1;
    int64_t size = 0;
    int code = files_download_open(ticket, &fd, &size, name, sizeof name, e, sizeof e);
    if (code != 200) return error(c, (unsigned)code, e);
    int64_t start = 0, end = size - 1;
    const char *range = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Range");
    bool partial = range != NULL;
    if (partial) {
        char *after = NULL;
        bool ok = !strncmp(range, "bytes=", 6) && !strchr(range, ',');
        if (ok && range[6] == '-') {
            long long last = strtoll(range + 7, &after, 10);
            ok = after != range + 7 && !*after && last > 0;
            start = ok ? (last >= size ? 0 : size - last) : 0;
        } else if (ok) {
            start = strtoll(range + 6, &after, 10);
            ok = after != range + 6 && *after == '-';
            if (ok && after[1]) {
                char *tail = NULL;
                long long last = strtoll(after + 1, &tail, 10);
                ok = !*tail && last >= start;
                if (last < end) end = last;
            }
        }
        if (!ok || start < 0 || start >= size) {
            close(fd);
            struct MHD_Response *r = MHD_create_response_from_buffer(0, (void *)"", MHD_RESPMEM_PERSISTENT);
            if (!r) return MHD_NO;
            char unsatisfied[64];
            snprintf(unsatisfied, sizeof unsatisfied, "bytes */%lld", (long long)size);
            MHD_add_response_header(r, "Content-Range", unsatisfied);
            enum MHD_Result rc = MHD_queue_response(c, 416, r);
            MHD_destroy_response(r);
            return rc;
        }
    }
    FileResponse *file = malloc(sizeof *file);
    if (!file) {
        close(fd);
        return MHD_NO;
    }
    *file = (FileResponse){fd, (uint64_t)start, (uint64_t)(end - start + 1)};
    /* MHD's sendfile fast path truncates responses on the PS4 SDK. Use bounded
     * reads and MHD's normal socket writer, including ranged downloads. */
    struct MHD_Response *r = MHD_create_response_from_callback(file->length, 64 * 1024,
        file_response_read, file, file_response_close);
    if (!r) {
        file_response_close(file);
        return MHD_NO;
    }
    /* filename= keeps to safe ASCII; filename*= carries the real name. */
    char plain[256], encoded[800], disposition[1200];
    size_t p = 0, q = 0;
    for (const unsigned char *s = (const unsigned char *)name; *s && p < sizeof plain - 1; s++)
        plain[p++] = *s >= 0x20 && *s < 0x7f && *s != '"' && *s != '\\' && *s != '%' ? (char)*s : '_';
    plain[p] = 0;
    for (const unsigned char *s = (const unsigned char *)name; *s && q < sizeof encoded - 4; s++)
        q += (size_t)(strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~", *s)
                          ? snprintf(encoded + q, sizeof encoded - q, "%c", *s)
                          : snprintf(encoded + q, sizeof encoded - q, "%%%02X", *s));
    snprintf(disposition, sizeof disposition, "attachment; filename=\"%s\"; filename*=UTF-8''%s", plain, encoded);
    MHD_add_response_header(r, "Content-Type", "application/octet-stream");
    MHD_add_response_header(r, "Content-Disposition", disposition);
    MHD_add_response_header(r, "Accept-Ranges", "bytes");
    MHD_add_response_header(r, "X-Content-Type-Options", "nosniff");
    MHD_add_response_header(r, "Referrer-Policy", "no-referrer");
    MHD_add_response_header(r, "Cache-Control", "no-store");
    MHD_add_response_header(r, "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
    if (partial) {
        char span[96];
        snprintf(span, sizeof span, "bytes %lld-%lld/%lld", (long long)start, (long long)end, (long long)size);
        MHD_add_response_header(r, "Content-Range", span);
    }
    enum MHD_Result rc = MHD_queue_response(c, partial ? 206 : 200, r);
    MHD_destroy_response(r);
    return rc;
}
typedef struct { unsigned host, origin, site; } AuthorityHeaders;
static enum MHD_Result authority_header(void *cls, enum MHD_ValueKind kind,
                                      const char *key, const char *value) {
    (void)kind; (void)value;
    AuthorityHeaders *headers = cls;
    if (!strcasecmp(key, "Host")) headers->host++;
    if (!strcasecmp(key, "Origin")) headers->origin++;
    if (!strcasecmp(key, "Sec-Fetch-Site")) headers->site++;
    return MHD_YES;
}
static enum MHD_Result route(struct MHD_Connection *c, const char *url, const char *method,
                             Request *req) {
    AuthorityHeaders authority = {0};
    MHD_get_connection_values(c, MHD_HEADER_KIND, authority_header, &authority);
    if (authority.host != 1 || authority.origin > 1 || authority.site > 1)
        return error(c, 403, "Origin does not match this console.");
    const char *host = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Host");
    if (!local_host(host))
        return error(c, 403, "Use the console IP address or a .local or .home.arpa hostname to access Orbit.");
    bool get = !strcmp(method, "GET"), post = !strcmp(method, "POST");
    if (!get && !post)
        return error(c, 405, "Method not supported.");
    const char *origin = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Origin");
    char expected[270];
    snprintf(expected, sizeof expected, "http://%s", host);
    if (origin && strcasecmp(origin, expected))
        return error(c, 403, "Origin does not match this console.");
    const char *site = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Sec-Fetch-Site");
    if (!strncmp(url, "/api/", 5) && site && strcmp(site, "same-origin") && strcmp(site, "none"))
        return error(c, 403, "Open Orbit directly on this console or your local network.");
    if (post) {
        const char *ct = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Content-Type");
        const bool binary_upload = !strcmp(url, "/api/v1/receive/chunk") || !strcmp(url, "/api/v1/custom-sources/upload");
        if (!ct || (binary_upload ? strcmp(ct, "application/octet-stream") : strncasecmp(ct, "application/json", 16)))
            return error(c, 415, binary_upload ? "Use application/octet-stream." : "Use application/json.");
    }
    /* Workers may release their snapshots during shutdown. Keep only the
     * retained service/update status readable while those workers drain. */
    if (orbit_is_stopping() && (post ||
        (!strncmp(url, "/api/", 5) && strcmp(url, "/api/v1/system") &&
         strcmp(url, "/api/v1/updates"))))
        return error(c, 503, "Orbit is stopping. Wait for shutdown before starting the saved payload.");
    if (get && !strncmp(url, "/api/v1/files/download/", 23))
        return file_download(c, url + 23);
    if (post && !strcmp(url, "/api/v1/custom-sources/upload")) {
        if (!authorized(c)) return error(c, 401, "Pair this device first.");
        const char *name = MHD_lookup_connection_value(c, MHD_GET_ARGUMENT_KIND, "name");
        char e[256] = {0};
        int code = custom_sources_upload(name, req->body, req->length, e, sizeof e);
        return code == 200 ? json_response(c, 200, custom_sources_status())
                           : error(c, (unsigned)code, e);
    }
    if (!strcmp(url, "/api/v1/zero/companion")) {
        if (!authorized(c)) return error(c,401,"Pair this device first.");
        if (get) return json_response(c,200,zero_companion_status(local_peer(c)));
        const union MHD_ConnectionInfo *info=MHD_get_connection_info(c,MHD_CONNECTION_INFO_CLIENT_ADDRESS);
        char peer[INET_ADDRSTRLEN]="",message[192]="";
        if(info && info->client_addr && info->client_addr->sa_family==AF_INET)
            inet_ntop(AF_INET,&((const struct sockaddr_in *)info->client_addr)->sin_addr,peer,sizeof peer);
        cJSON *input=cJSON_Parse((const char *)req->body);
        int code=zero_companion_update(input,peer,local_peer(c),message,sizeof message);cJSON_Delete(input);
        return code>=400?error(c,code,message):json_response(c,200,zero_companion_status(false));
    }
    if (!strcmp(url, "/api/v1/zero/probe")) {
        if (!authorized(c)) return error(c,401,"Pair this device first.");
        if (get) return json_response(c,200,zero_probe_status());
        cJSON *input = cJSON_Parse((const char *)req->body); char message[256] = {0};
        int code = zero_probe_request(json_text(input,"releaseId"),message,sizeof message); cJSON_Delete(input);
        return code >= 400 ? error(c,code,message) : json_response(c,code,zero_probe_status());
    }
    if (!strcmp(url, "/api/v1/links")) {
        if (!authorized(c)) return error(c, 401, "Pair this device first.");
        if (get) return json_response(c, 200, links_status());
        cJSON *input = cJSON_Parse((const char *)req->body);
        char message[256] = {0};
        int code = links_request(input, message, sizeof message);
        cJSON_Delete(input);
        return code == 202 ? json_response(c, 202, links_status()) : error(c, (unsigned)code, message);
    }
    if (!strncmp(url, "/api/v1/receive", 15) && (!url[15] || url[15] == '/')) {
        if (!authorized(c)) return error(c, 401, "Pair this device first.");
        const char *auth = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Authorization");
        /* A freshly paired client may retain its former receiver identity by
         * proving possession of the former secret too. The old secret alone
         * never authorizes a request; normal bearer authorization above is
         * mandatory. Receiver ownership and all file checks remain unchanged. */
        const char *previous = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "X-Orbit-Previous-Pairing");
        if (previous && (strlen(previous) != 64 || strspn(previous, "0123456789abcdef") != 64))
            return error(c, 400, "Invalid previous pairing proof.");
        unsigned char hash[32]; unsigned length = 0; char owner[65];
        if (!EVP_Digest(previous ? previous : auth + 7, 64, hash, &length, EVP_sha256(), NULL) || length != 32)
            return error(c, 503, "Could not identify the paired client.");
        for (int i = 0; i < 32; i++) snprintf(owner + i * 2, 3, "%02x", hash[i]);
        if (get && !strcmp(url, "/api/v1/receive")) return json_response(c, 200, receive_status(owner));
        if (!post) return error(c, 405, "Method not supported.");
        char message[256] = {0}; int code;
        if (!strcmp(url, "/api/v1/receive/recover")) {
            cJSON *input = cJSON_Parse((const char *)req->body);
            if (!cJSON_IsObject(input)) { cJSON_Delete(input); return error(c, 400, "Invalid receiver request."); }
            cJSON *recovery = NULL;
            code = receive_recover(input, owner, message, sizeof message, &recovery);
            cJSON_Delete(input);
            if (recovery) return json_response(c, code, recovery);
        } else if (!strcmp(url, "/api/v1/receive/bundle")) {
            cJSON *input = cJSON_Parse((const char *)req->body);
            if (!cJSON_IsObject(input)) { cJSON_Delete(input); return error(c, 400, "Invalid receiver request."); }
            code = receive_bundle(json_text(input, "action"), input, owner, message, sizeof message);
            cJSON_Delete(input);
        } else if (!strcmp(url, "/api/v1/receive/chunk")) {
            code = receive_chunk(MHD_lookup_connection_value(c,MHD_HEADER_KIND,"X-Orbit-Transfer"),
                MHD_lookup_connection_value(c,MHD_HEADER_KIND,"X-Orbit-Offset"),
                MHD_lookup_connection_value(c,MHD_HEADER_KIND,"X-Orbit-SHA256"),
                &req->body, req->length, owner, message, sizeof message);
        } else {
            const char *action = !strcmp(url,"/api/v1/receive") ? "begin" :
                !strcmp(url,"/api/v1/receive/resume") ? "resume" :
                !strcmp(url,"/api/v1/receive/finish") ? "finish" :
                !strcmp(url,"/api/v1/receive/cancel") ? "cancel" :
                !strcmp(url,"/api/v1/receive/abandon") ? "abandon" : "";
            cJSON *input = cJSON_Parse((const char *)req->body);
            if (!*action || !cJSON_IsObject(input)) { cJSON_Delete(input); return error(c,400,"Invalid receiver request."); }
            code = receive_command(action,input,owner,message,sizeof message); cJSON_Delete(input);
        }
        return code >= 400 ? error(c,code,message) : json_response(c,code,receive_status(owner));
    }
    if (get && !strcmp(url, "/api/v1/system")) {
        cJSON *o = cJSON_CreateObject();
        cJSON_AddItemToObject(o, "power", power_status());
        cJSON_AddStringToObject(o, "name", "Orbit Plus");
        cJSON_AddStringToObject(o, "version", ORBIT_VERSION);
        cJSON_AddStringToObject(o, "instanceId", orbit.instance_id);
        cJSON_AddBoolToObject(o, "stopping", orbit_is_stopping());
        cJSON_AddNumberToObject(o, "receiveProtocol", 1);
        cJSON_AddNumberToObject(o, "packageInstallProtocol", 1);
        /* Stream & install: the PS4 reads the package over HTTP from Orbit Zero as a
         * download task (backend/package_platform.c). */
        cJSON_AddNumberToObject(o, "packageStreamProtocol", 1);
        /* On-console direct PKG streaming from pasted HTTP/HTTPS links via loopback proxy. */
        cJSON_AddNumberToObject(o, "directStreamProtocol", 1);
        /* Folder transfers are an addition; protocol 1 clients are unaffected. */
        cJSON_AddNumberToObject(o, "receiveFolders", 1);
        cJSON_AddNumberToObject(o, "receivePairingRecovery", 1);
        cJSON_AddNumberToObject(o, "receiveSocketBuffer", atomic_load(&listener_receive_buffer));
        cJSON_AddBoolToObject(o, "receiveAvailable", receive_available());
        /* POST /api/v1/zero/link: Zero hands over a provider link it caught. */
        cJSON_AddNumberToObject(o, "zeroLinkProtocol", 1);
        /* POST /api/v1/links and replace-link: downloads from pasted links. */
        cJSON_AddNumberToObject(o, "linksProtocol", 1);
        /* /api/v1/space: Free up space. */
        cJSON_AddNumberToObject(o, "spaceProtocol", 1);
        /* GET /api/v1/game-updates and /api/v1/bundles (Get everything, Update). */
        cJSON_AddNumberToObject(o, "bundleProtocol", 1);
        cJSON_AddStringToObject(o, "platform", ORBIT_PLATFORM);
        cJSON_AddBoolToObject(o, "paired", authorized(c));
        cJSON_AddBoolToObject(o, "localSessionAvailable", local_peer(c));
#if defined(ORBIT_DESKTOP) && !defined(ORBIT_TEST)
        cJSON_AddBoolToObject(o, "pairNotificationAvailable", false);
#else
        cJSON_AddBoolToObject(o, "pairNotificationAvailable", true);
#endif
        cJSON_AddBoolToObject(o, "consoleValidated", false);
        cJSON_AddStringToObject(o, "targetFirmware", "12.00 / GoldHEN · elfldr");
        char firmware[16];
        firmware_text(orbit.firmware, firmware, sizeof firmware);
        if (*firmware) cJSON_AddStringToObject(o, "firmware", firmware);
        pthread_mutex_lock(&orbit.mutex);
        cJSON_AddBoolToObject(o, "stateHealthy", !orbit.state_failed);
        cJSON_AddNumberToObject(o, "catalogueRevision", orbit.catalog_revision);
        cJSON_AddBoolToObject(o, "customSourcesOnly", orbit.custom_sources_only);
        cJSON_AddNumberToObject(o, "customSourcesRevision", orbit.custom_sources_revision);
        cJSON_AddStringToObject(o, "preferredStorage", orbit.preferred_storage);
        cJSON_AddBoolToObject(o, "deleteArchives", orbit.delete_archives);
        cJSON_AddBoolToObject(o, "extractArchives", orbit.extract_archives);
        cJSON_AddBoolToObject(o, "downloadNotifications", orbit.download_notifications);
        cJSON *events = cJSON_AddObjectToObject(o, "notificationEvents");
        for (unsigned i = 0; notify_event_name(i); i++)
            cJSON_AddBoolToObject(events, notify_event_name(i), orbit.notify_events & (1u << i));
        cJSON_AddBoolToObject(o, "deletePackages", orbit.delete_packages);
        cJSON_AddBoolToObject(o, "autoInstall", orbit.auto_install);
        cJSON_AddBoolToObject(o, "sequentialInstall", orbit.sequential_install);
        cJSON_AddStringToObject(o, "historyFiles", *orbit.history_files ? orbit.history_files : "ask");
        cJSON_AddBoolToObject(o, "historyRemovalAvailable", true);
        cJSON_AddBoolToObject(o, "ntfyEnabled", ntfy_enabled());
        cJSON_AddNumberToObject(o, "concurrentDownloads", orbit.concurrent_downloads);
        cJSON_AddNumberToObject(o, "downloadConnections", orbit.download_connections);
        download_policy_json(o, &orbit.download_policy);
        cJSON_AddNumberToObject(o, "httpPort", orbit.port);
        cJSON_AddStringToObject(o, "launcherStatus", orbit.launcher_status);
        cJSON_AddStringToObject(o, "launcherError", orbit.launcher_error);
        cJSON_AddStringToObject(o, "launcherRegistrationMethod",
                                orbit.launcher_registration_method);
        pthread_mutex_unlock(&orbit.mutex);
        return json_response(c, 200, o);
    }
    if (get && !strcmp(url, "/api/v1/catalog/updates"))
        return json_response(c, 200, catalog_status());
    if (get && !strcmp(url, "/api/v1/game-updates"))
        return serve_cached_json(c, CACHE_GAME_UPDATES, build_game_updates_json);
    if (get && !strcmp(url, "/api/v1/catalog"))
        return serve_cached_json(c, CACHE_CATALOG, build_catalog_json);
    if (get && !strcmp(url, "/api/v1/addons"))
        return serve_cached_json(c, CACHE_ADDONS, build_addons_json);
    if (get && !strcmp(url, "/api/v1/sources")) {
        pthread_mutex_lock(&orbit.mutex);
        cJSON *o = sources_json_locked();
        pthread_mutex_unlock(&orbit.mutex);
        return json_response(c, 200, o);
    }
    if (get && !strcmp(url, "/api/v1/custom-sources"))
        return json_response(c, 200, custom_sources_status());
    if (get && !strcmp(url, "/api/v1/custom-sources/files")) {
        if (!authorized(c)) return error(c, 401, "Pair this device first.");
        return json_response(c, 200, custom_sources_scan_files());
    }
    if (get && !strcmp(url, "/api/v1/custom-sources/catalog"))
        return serve_cached_json(c, CACHE_CUSTOM_CATALOG, custom_sources_catalog_json);
    if (get && !strcmp(url, "/api/v1/custom-sources/game")) {
        const char *id = MHD_lookup_connection_value(c, MHD_GET_ARGUMENT_KIND, "id");
        char e[256] = {0};
        cJSON *o = custom_sources_game_json(id, e, sizeof e);
        return o ? json_response(c, 200, o) : error(c, 404, *e ? e : "Unknown custom game.");
    }
    if (get && !strcmp(url, "/api/v1/languages")) {
        const char *id = MHD_lookup_connection_value(c, MHD_GET_ARGUMENT_KIND, "gameId");
        const char *tid = MHD_lookup_connection_value(c, MHD_GET_ARGUMENT_KIND, "titleId");
        char e[256] = {0};
        cJSON *o = NULL;
        int code = game_languages_get(id, tid, &o, e, sizeof e);
        return o ? json_response(c, (unsigned)code, o) : error(c, (unsigned)code, *e ? e : "Unknown game.");
    }
    if (get && !strcmp(url, "/orbit-capture.user.js")) {
        char origin_host[96] = "";
        const char *hdr_host = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Host");
        if (hdr_host && *hdr_host && strlen(hdr_host) < sizeof origin_host &&
            strspn(hdr_host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-") ==
                strlen(hdr_host)) {
            copy_text(origin_host, sizeof origin_host, hdr_host);
        } else {
            char lan[64] = "";
            orbit_lan_address(lan, sizeof lan);
            snprintf(origin_host, sizeof origin_host, "%s:%d", lan[0] ? lan : "127.0.0.1", orbit.port);
        }
        char script[4096];
        int n = snprintf(
            script, sizeof script,
            "// ==UserScript==\n"
            "// @name         Orbit Plus PS4 Auto-Capture\n"
            "// @namespace    https://github.com/hmz4z/orbit-plus\n"
            "// @version      " ORBIT_VERSION "\n"
            "// @description  Sends the generated provider download link back to Orbit Plus on PS4 after you complete verification.\n"
            "// @match        https://vik1ngf1le.online/f/*\n"
            "// @match        https://vikingfile.com/f/*\n"
            "// @match        https://vik1ngfile.site/f/*\n"
            "// @match        https://akirabox.com/*\n"
            "// @match        https://akirabox.to/*\n"
            "// @match        https://1fichier.com/?*\n"
            "// @match        https://datanodes.to/*\n"
            "// @grant        none\n"
            "// @run-at       document-idle\n"
            "// ==/UserScript==\n"
            "(function(){\n"
            "  'use strict';\n"
            "  const ORBIT = 'http://%s';\n"
            "  const RE = /\\.r2\\.cloudflarestorage\\.com\\/.*response-content-disposition=|\\.s3\\.bhs\\.io\\.cloud\\.ovh\\.net\\/.*response-content-disposition=|vikingfile\\.com\\/(?:d|download)\\/|vik1ngf1le\\.online\\/d\\/|akirabox\\.(?:com|to)\\/download\\/|\\/\\/a-[^/]+\\.1fichier\\.com\\/|tunnel5\\.dlproxy\\.uk\\//i;\n"
            "  if (location.hash === '#orbit') {\n"
            "    try { sessionStorage.setItem('orbit_auto', '1'); } catch (e) {}\n"
            "  }\n"
            "  let sent = false, pill = null;\n"
            "  function isAuto() {\n"
            "    if (location.hash === '#orbit') return true;\n"
            "    try { return sessionStorage.getItem('orbit_auto') === '1'; } catch (e) { return false; }\n"
            "  }\n"
            "  function handoff(href) {\n"
            "    if (sent || !href) return;\n"
            "    sent = true;\n"
            "    try { sessionStorage.removeItem('orbit_auto'); } catch (e) {}\n"
            "    location.href = ORBIT + '/?submitUrl=' + encodeURIComponent(href);\n"
            "  }\n"
            "  function findLink() {\n"
            "    const anchors = document.querySelectorAll('a[href]');\n"
            "    for (let i = 0; i < anchors.length; i++) {\n"
            "      const h = anchors[i].href;\n"
            "      if (h && RE.test(h)) return h;\n"
            "    }\n"
            "    return '';\n"
            "  }\n"
            "  function showPill(href) {\n"
            "    if (pill) { pill.dataset.href = href; return; }\n"
            "    pill = document.createElement('button');\n"
            "    pill.type = 'button';\n"
            "    pill.dataset.href = href;\n"
            "    pill.textContent = 'Send to PS4 (Orbit)';\n"
            "    Object.assign(pill.style, {\n"
            "      position: 'fixed', right: '16px', bottom: '16px', zIndex: '2147483647',\n"
            "      padding: '12px 18px', borderRadius: '999px', border: 'none',\n"
            "      background: '#0ea5e9', color: '#fff', font: '600 15px/1 system-ui,sans-serif',\n"
            "      boxShadow: '0 8px 24px rgba(0,0,0,0.35)', cursor: 'pointer'\n"
            "    });\n"
            "    pill.addEventListener('click', function(){ handoff(pill.dataset.href); });\n"
            "    document.body && document.body.appendChild(pill);\n"
            "  }\n"
            "  function scan() {\n"
            "    if (sent) return;\n"
            "    const href = findLink();\n"
            "    if (!href) return;\n"
            "    if (isAuto()) handoff(href);\n"
            "    else showPill(href);\n"
            "  }\n"
            "  document.addEventListener('click', function(ev) {\n"
            "    const a = ev.target && ev.target.closest ? ev.target.closest('a[href]') : null;\n"
            "    if (a && a.href && RE.test(a.href) && isAuto()) {\n"
            "      ev.preventDefault();\n"
            "      handoff(a.href);\n"
            "    }\n"
            "  }, true);\n"
            "  new MutationObserver(scan).observe(document.documentElement, {\n"
            "    childList: true, subtree: true, attributes: true, attributeFilter: ['href', 'class']\n"
            "  });\n"
            "  setInterval(scan, 400);\n"
            "  scan();\n"
            "})();\n",
            origin_host);
        if (n <= 0 || (size_t)n >= sizeof script) return error(c, 500, "Could not build capture script.");
        return respond(c, 200, script, (size_t)n, "text/javascript; charset=utf-8");
    }
    if (get && !strncmp(url, "/api/v1/art/", 12)) {
        /* Catalogue & custom-source artwork for both the TV app and browser
         * storefront (backend/art.c). Only known game IDs are served; never
         * client-supplied URLs. */
        char game[64] = {0}, kind[8] = {0}, trailing;
        if (sscanf(url + 12, "%63[^/]/%7[^/]%c", game, kind, &trailing) != 2)
            return error(c, 404, "Unknown artwork.");
        unsigned char *data = NULL;
        size_t size = 0;
        char mime[16] = {0};
        int code = art_get(game, kind, &data, &size, mime, sizeof mime);
        if (code == 200) {
            struct MHD_Response *r = MHD_create_response_from_buffer(
                size, data, MHD_RESPMEM_MUST_FREE);
            if (!r) { free(data); return MHD_NO; }
            MHD_add_response_header(r, "Content-Type", mime);
            MHD_add_response_header(r, "X-Content-Type-Options", "nosniff");
            MHD_add_response_header(r, "Referrer-Policy", "no-referrer");
            MHD_add_response_header(r, "Cache-Control", "public, max-age=86400");
            enum MHD_Result rc = MHD_queue_response(c, 200, r);
            MHD_destroy_response(r);
            return rc;
        }
        if (code == 202) {
            cJSON *o = cJSON_CreateObject();
            cJSON_AddBoolToObject(o, "pending", true);
            return json_response(c, 202, o);
        }
        return error(c, (unsigned)code,
                     code == 404   ? "Unknown artwork."
                     : code == 503 ? "Artwork is busy. Try again shortly."
                                   : "This artwork could not be loaded.");
    }
    if (get && !strcmp(url, "/api/v1/custom-sources/download")) {
        if (!authorized(c)) return error(c, 401, "Pair this device first.");
        return json_response(c, 200, custom_sources_download_status());
    }
    if (get && !strcmp(url, "/api/v1/session")) {
        if (!local_peer(c))
            return error(c, 403, "Pair this device using the code shown on your PS4.");
        char address[INET_ADDRSTRLEN];
        orbit_lan_address(address, sizeof address);
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "address", address);
        /* The TV app passes the console's language for notifications: the
         * service can't ask the console for it (see notify.c). */
        const char *language = notify_language_code(
            MHD_lookup_connection_value(c, MHD_GET_ARGUMENT_KIND, "language"));
        pthread_mutex_lock(&orbit.mutex);
        if (language) notify_set_language(language);
        if (!orbit.token_count) {
            random_hex(orbit.tokens[0], 32);
            orbit.token_count = 1;
        }
        int rc = state_save_locked();
        cJSON_AddStringToObject(o, "token", orbit.tokens[0]);
        cJSON_AddStringToObject(o, "pairCode", orbit.pair_code);
        pthread_mutex_unlock(&orbit.mutex);
        if (rc) {
            cJSON_Delete(o);
            return error(c, 503, "Could not save pairing.");
        }
        return json_response(c, 200, o);
    }
    cJSON *input = NULL;
    if (post) {
        input = cJSON_Parse((const char *)req->body);
        if (!cJSON_IsObject(input)) {
            cJSON_Delete(input);
            return error(c, 400, "Expected a JSON object.");
        }
    }
    if (post && !strcmp(url, "/api/v1/pair/show")) {
        cJSON_Delete(input);
        struct timespec clock;
        if (clock_gettime(CLOCK_MONOTONIC, &clock))
            return error(c, 503, "Could not show the pairing code. Try again.");
        pthread_mutex_lock(&orbit.mutex);
        time_t remaining = orbit.pair_notify_after - clock.tv_sec;
        int rc = 0;
        if (remaining <= 0) {
            rc = pairing_notify();
            /* Failed notifications are throttled too, so repeated requests cannot flood the API. */
            orbit.pair_notify_after = clock.tv_sec + 30;
        }
        pthread_mutex_unlock(&orbit.mutex);
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "retryAfter", remaining > 0 ? (double)remaining : 30);
        if (remaining > 0)
            cJSON_AddStringToObject(o, "error", "Wait a moment before showing the code again.");
        else if (rc)
            cJSON_AddStringToObject(
                o, "error",
                "Could not show a notification. Open Pair devices in Orbit on your PS4.");
        else
            cJSON_AddBoolToObject(o, "shown", true);
        /* Only the console displays the code. This response never grants a session or token. */
        return json_response(c, remaining > 0 ? 429 : rc ? 503 : 200, o);
    }
    if (post && !strcmp(url, "/api/v1/pair")) {
        pthread_mutex_lock(&orbit.mutex);
        time_t now = time(NULL);
        int code = 200;
        char token[65] = {0};
        if (now < orbit.pair_locked_until)
            code = 429;
        else if (strlen(json_text(input, "code")) != 6 ||
                 CRYPTO_memcmp(json_text(input, "code"), orbit.pair_code, 6) != 0) {
            code = 403;
            if (++orbit.pair_failures >= 5) {
                orbit.pair_locked_until = now + 60;
                orbit.pair_failures = 0;
            }
        } else {
            /* With all 16 slots taken, the pairing unused for longest makes
             * way; that device is asked to pair again. Slot 0 is the console's
             * own session and is never replaced. */
            const size_t count = orbit.token_count;
            size_t slot = count;
            if (slot == 16) {
                slot = 1;
                for (size_t i = 2; i < 16; i++)
                    if (orbit.token_used[i] < orbit.token_used[slot]) slot = i;
            }
            char replaced[65];
            const time_t replaced_used = orbit.token_used[slot];
            copy_text(replaced, sizeof replaced, orbit.tokens[slot]);
            random_hex(token, 32);
            copy_text(orbit.tokens[slot], 65, token);
            orbit.token_used[slot] = now;
            if (slot == count) orbit.token_count++;
            orbit.pair_failures = 0;
            if (state_save_locked()) {
                copy_text(orbit.tokens[slot], 65, replaced);
                orbit.token_used[slot] = replaced_used;
                orbit.token_count = count;
                code = 503;
            }
            OPENSSL_cleanse(replaced, sizeof replaced);
        }
        pthread_mutex_unlock(&orbit.mutex);
        cJSON_Delete(input);
        if (code != 200)
            return error(c, (unsigned)code,
                         code == 429   ? "Too many attempts. Wait one minute."
                                       : "Pairing failed. Check the console code.");
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "token", token);
        return json_response(c, 200, o);
    }
    if (!strncmp(url, "/api/", 5)) {
        if (!authorized(c)) {
            cJSON_Delete(input);
            return error(c, 401, "Pair this device with your PS4 to continue.");
        }
        if (post && !strcmp(url, "/api/v1/installations/stream")) {
            const union MHD_ConnectionInfo *info = MHD_get_connection_info(c, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
            char peer[INET_ADDRSTRLEN] = "", e[256] = "";
            if (info && info->client_addr && info->client_addr->sa_family == AF_INET)
                inet_ntop(AF_INET, &((const struct sockaddr_in *)info->client_addr)->sin_addr, peer, sizeof peer);
            int code = packages_stream(input, peer, e, sizeof e); cJSON_Delete(input);
            return code == 202 ? json_response(c, 202, packages_status()) : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/installations/files")) {
            char e[256] = {0}; int code = 200;
            cJSON *o = packages_remove_files(input, &code, e, sizeof e); cJSON_Delete(input);
            return o ? json_response(c, 200, o) : error(c, (unsigned)code, e);
        }
        if ((get || post) && !strcmp(url, "/api/v1/installations")) {
            char e[256] = {0};
            int code = post ? packages_action(input, e, sizeof e) : 200;
            cJSON_Delete(input);
            return code == 200 || code == 202 ? json_response(c, (unsigned)code, packages_status()) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/storage"))
            return json_response(c, 200, storage_json());
        if (post && !strcmp(url, "/api/v1/files/list")) {
            char e[256] = {0};
            int code = 200;
            cJSON *o = files_list(input, &code, e, sizeof e);
            cJSON_Delete(input);
            return o ? json_response(c, 200, o) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/files/status")) {
            cJSON_Delete(input);
            return json_response(c, 200, files_status());
        }
        if (post && !strcmp(url, "/api/v1/files/action")) {
            char e[256] = {0};
            int code = files_action(input, e, sizeof e);
            cJSON_Delete(input);
            return code < 300 ? json_response(c, (unsigned)code, files_status()) : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/files/link")) {
            char e[256] = {0};
            cJSON *o = NULL;
            int code = files_link(input, &o, e, sizeof e);
            cJSON_Delete(input);
            return o ? json_response(c, 200, o) : error(c, (unsigned)code, e);
        }
        if ((get || post) && !strcmp(url, "/api/v1/space")) {
            char e[256] = {0}; int code = 200;
            const char *action = post ? json_text(input, "action") : "";
            cJSON *o = NULL;
            if (!post) o = space_status();
            else if (!strcmp(action, "list")) o = space_list(json_text(input, "storageId"), &code, e, sizeof e);
            else if (!strcmp(action, "delete")) { code = space_delete(input, e, sizeof e); if (code == 202) o = space_status(); }
            else { code = 400; copy_text(e, sizeof e, "Expected list or delete."); }
            cJSON_Delete(input);
            return o ? json_response(c, (unsigned)code, o) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/history")) { cJSON_Delete(input); return json_response(c, 200, history_status()); }
        if (post && !strcmp(url, "/api/v1/history")) {
            char e[256] = {0}; int code;
            if (!strcmp(json_text(input, "action"), "preview")) {
                cJSON *o = history_preview(input, &code, e, sizeof e); cJSON_Delete(input);
                return o ? json_response(c, (unsigned)code, o) : error(c, (unsigned)code, e);
            }
            code = history_action(input, e, sizeof e); cJSON_Delete(input);
            return code < 300 ? json_response(c, (unsigned)code, history_status()) : error(c, (unsigned)code, e);
        }
        if ((get || post) && !strcmp(url, "/api/v1/power")) {
            char e[256] = {0};
            int code = post ? power_action(input, e, sizeof e) : 200;
            cJSON_Delete(input);
            return code < 300 ? json_response(c, 200, power_status()) : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/power/work")) {
            const char *auth = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Authorization");
            char e[256] = {0};
            int code = power_client_work(input, auth + 7, e, sizeof e);
            cJSON_Delete(input);
            return code < 300 ? json_response(c, 200, power_status()) : error(c, (unsigned)code, e);
        }
        if ((get || post) && !strcmp(url, "/api/v1/settings/downloads")) {
            const cJSON *limit = cJSON_GetObjectItemCaseSensitive(input, "concurrentDownloads");
            if (post && limit && (!cJSON_IsNumber(limit) || limit->valuedouble < 1 ||
                limit->valuedouble > ORBIT_MAX_DOWNLOADS || limit->valuedouble != limit->valueint)) {
                cJSON_Delete(input);
                return error(c, 400, "Choose a whole number from 1 to 8.");
            }
            const cJSON *connections = cJSON_GetObjectItemCaseSensitive(input, "downloadConnections");
            if (post && connections && (!cJSON_IsNumber(connections) || connections->valuedouble < 1 ||
                connections->valuedouble > ORBIT_MAX_RANGES || connections->valuedouble != connections->valueint)) {
                cJSON_Delete(input);
                return error(c, 400, "Choose 1 to 64 connections per download.");
            }
            pthread_mutex_lock(&orbit.mutex);
            unsigned previous = orbit.concurrent_downloads, previous_connections = orbit.download_connections;
            DownloadPolicy previous_policy = orbit.download_policy;
            if (post && (!cJSON_IsObject(input) || !input->child ||
                         !download_policy_patch(input, &orbit.download_policy))) {
                pthread_mutex_unlock(&orbit.mutex);
                cJSON_Delete(input);
                return error(c, 400, "Use retries 0–10, delay 1–300 seconds, timeout 15–600 seconds and minimum speed 1–1024 KiB/s.");
            }
            if (post && limit) orbit.concurrent_downloads = (unsigned)limit->valueint;
            if (post && connections) orbit.download_connections = (unsigned)connections->valueint;
            int rc = post ? state_save_locked() : 0;
            if (rc) { orbit.concurrent_downloads = previous; orbit.download_connections = previous_connections; orbit.download_policy = previous_policy; }
            else if (post) pthread_cond_broadcast(&orbit.changed);
            cJSON *o = cJSON_CreateObject();
            cJSON_AddNumberToObject(o, "concurrentDownloads", orbit.concurrent_downloads);
            cJSON_AddNumberToObject(o, "downloadConnections", orbit.download_connections);
            download_policy_json(o, &orbit.download_policy);
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            if (rc) {
                cJSON_Delete(o);
                return error(c, 503, "Could not save the setting.");
            }
            return json_response(c, 200, o);
        }
        if ((get || post) && !strcmp(url, "/api/v1/settings/notifications")) {
            /* console (or 1.5.0's downloadNotifications): notifications on this PS4. events:
             * {downloadFinished…: bool}, any of them, chosen for the PS4 and ntfy alike. */
            const cJSON *value = cJSON_GetObjectItemCaseSensitive(input, "console");
            if (!value) value = cJSON_GetObjectItemCaseSensitive(input, "downloadNotifications");
            const cJSON *events = cJSON_GetObjectItemCaseSensitive(input, "events"), *event;
            bool valid = (!value || cJSON_IsBool(value)) && (!events || cJSON_IsObject(events)) && (value || events);
            unsigned chosen = 0, cleared = 0;
            const cJSON *event_map = cJSON_IsObject(events) ? events : NULL;
            cJSON_ArrayForEach(event, event_map) {
                unsigned i = 0;
                while (notify_event_name(i) && strcmp(event->string, notify_event_name(i))) i++;
                if (!notify_event_name(i) || !cJSON_IsBool(event)) valid = false;
                else if (cJSON_IsTrue(event)) chosen |= 1u << i;
                else cleared |= 1u << i;
            }
            if (post && !valid) {
                cJSON_Delete(input);
                return error(c, 400, "Expected console or events.");
            }
            pthread_mutex_lock(&orbit.mutex);
            bool previous = orbit.download_notifications;
            unsigned previous_events = orbit.notify_events;
            if (post && value) orbit.download_notifications = cJSON_IsTrue(value);
            if (post) orbit.notify_events = (orbit.notify_events | chosen) & ~cleared;
            int rc = post ? state_save_locked() : 0;
            if (rc) {
                orbit.download_notifications = previous;
                orbit.notify_events = previous_events;
            }
            cJSON *o = cJSON_CreateObject();
            cJSON_AddBoolToObject(o, "console", orbit.download_notifications);
            cJSON_AddBoolToObject(o, "downloadNotifications", orbit.download_notifications);
            cJSON *list = cJSON_AddObjectToObject(o, "events");
            for (unsigned i = 0; notify_event_name(i); i++)
                cJSON_AddBoolToObject(list, notify_event_name(i), orbit.notify_events & (1u << i));
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            if (rc) {
                cJSON_Delete(o);
                return error(c, 503, "Could not save the setting.");
            }
            if (post) updates_wake();
            return json_response(c, 200, o);
        }
        if ((get || post) && !strcmp(url, "/api/v1/settings/installation")) {
            const cJSON *value = cJSON_GetObjectItemCaseSensitive(input, "deletePackages");
            const cJSON *auto_inst = cJSON_GetObjectItemCaseSensitive(input, "autoInstall");
            const cJSON *seq_inst = cJSON_GetObjectItemCaseSensitive(input, "sequentialInstall");
            if (post && ((!value && !auto_inst && !seq_inst) ||
                         (value && !cJSON_IsBool(value)) ||
                         (auto_inst && !cJSON_IsBool(auto_inst)) ||
                         (seq_inst && !cJSON_IsBool(seq_inst)))) {
                cJSON_Delete(input);
                return error(c, 400, "Expected deletePackages, autoInstall, or sequentialInstall.");
            }
            pthread_mutex_lock(&orbit.mutex);
            bool previous = orbit.delete_packages, previous_auto = orbit.auto_install,
                 previous_seq = orbit.sequential_install;
            if (post && value) orbit.delete_packages = cJSON_IsTrue(value);
            if (post && auto_inst) orbit.auto_install = cJSON_IsTrue(auto_inst);
            if (post && seq_inst) orbit.sequential_install = cJSON_IsTrue(seq_inst);
            int rc = post ? state_save_locked() : 0;
            if (rc) {
                orbit.delete_packages = previous;
                orbit.auto_install = previous_auto;
                orbit.sequential_install = previous_seq;
            } else if (post) {
                pthread_cond_broadcast(&orbit.changed);
            }
            cJSON *o = cJSON_CreateObject();
            cJSON_AddBoolToObject(o, "deletePackages", orbit.delete_packages);
            cJSON_AddBoolToObject(o, "autoInstall", orbit.auto_install);
            cJSON_AddBoolToObject(o, "sequentialInstall", orbit.sequential_install);
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            if (rc) {
                cJSON_Delete(o);
                return error(c, 503, "Could not save the setting.");
            }
            return json_response(c, 200, o);
        }
        if ((get || post) && !strcmp(url, "/api/v1/settings/extraction")) {
            /* Either or both. Turning extraction off applies to downloads added
             * afterwards; queued ones keep the choice they were added with. */
            const cJSON *value = cJSON_GetObjectItemCaseSensitive(input, "deleteArchives");
            const cJSON *extract = cJSON_GetObjectItemCaseSensitive(input, "extractArchives");
            if (post && ((!value && !extract) || (value && !cJSON_IsBool(value)) || (extract && !cJSON_IsBool(extract)))) {
                cJSON_Delete(input);
                return error(c, 400, "Expected deleteArchives or extractArchives.");
            }
            pthread_mutex_lock(&orbit.mutex);
            bool previous = orbit.delete_archives, previous_extract = orbit.extract_archives;
            if (post && value) orbit.delete_archives = cJSON_IsTrue(value);
            if (post && extract) orbit.extract_archives = cJSON_IsTrue(extract);
            int rc = post ? state_save_locked() : 0;
            if (rc) { orbit.delete_archives = previous; orbit.extract_archives = previous_extract; }
            cJSON *o = cJSON_CreateObject();
            cJSON_AddBoolToObject(o, "deleteArchives", orbit.delete_archives);
            cJSON_AddBoolToObject(o, "extractArchives", orbit.extract_archives);
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            if (rc) {
                cJSON_Delete(o);
                return error(c, 503, "Could not save the setting.");
            }
            return json_response(c, 200, o);
        }
        if (post && !strcmp(url, "/api/v1/storage/preferred")) {
            const cJSON *id = cJSON_GetObjectItemCaseSensitive(input, "storageId");
            char e[256] = {0}, chosen[24] = {0};
            int code = 400;
            if (cJSON_IsString(id) && strlen(id->valuestring) < sizeof chosen) {
                copy_text(chosen, sizeof chosen, id->valuestring);
                code = storage_prefer(chosen, e, sizeof e);
            }
            cJSON_Delete(input);
            if (code != 200)
                return error(c, (unsigned)code, code == 400 ? "Expected storageId." : e);
            cJSON *o = cJSON_CreateObject();
            cJSON_AddStringToObject(o, "preferredStorage", chosen);
            return json_response(c, 200, o);
        }
        if (get && !strcmp(url, "/api/v1/debrid"))
            return json_response(c, 200, debrid_status());
        if (post && !strcmp(url, "/api/v1/debrid")) {
            char e[256] = {0};
            int code = debrid_action(input, e, sizeof e);
            cJSON *key = cJSON_GetObjectItemCaseSensitive(input, "apiKey");
            if (cJSON_IsString(key)) OPENSSL_cleanse(key->valuestring, strlen(key->valuestring));
            cJSON_Delete(input);
            return code == 200 || code == 202 ? json_response(c, (unsigned)code, debrid_status()) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/archive-account")) {
            cJSON_Delete(input);
            return json_response(c, 200, archive_account_status());
        }
        if (post && !strcmp(url, "/api/v1/archive-account")) {
            char e[256] = {0};
            int code = archive_account_action(input, e, sizeof e);
            const char *secrets[] = {"email", "password"};
            for (size_t i = 0; i < 2; i++) {
                cJSON *v = cJSON_GetObjectItemCaseSensitive(input, secrets[i]);
                if (cJSON_IsString(v)) OPENSSL_cleanse(v->valuestring, strlen(v->valuestring));
            }
            cJSON_Delete(input);
            return code == 200 ? json_response(c, 200, archive_account_status()) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/viking-pass")) {
            cJSON_Delete(input);
            return json_response(c, 200, viking_pass_status());
        }
        if (post && !strcmp(url, "/api/v1/viking-pass")) {
            char e[256] = {0};
            int code = viking_pass_action(input, e, sizeof e);
            cJSON *secret = cJSON_GetObjectItemCaseSensitive(input, "pass");
            if (cJSON_IsString(secret)) OPENSSL_cleanse(secret->valuestring, strlen(secret->valuestring));
            cJSON_Delete(input);
            return code == 200 ? json_response(c, 200, viking_pass_status()) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/settings/ntfy")) {
            cJSON_Delete(input);
            return json_response(c, 200, ntfy_status());
        }
        if (post && !strcmp(url, "/api/v1/settings/ntfy")) {
            char e[256] = {0};
            int code = ntfy_configure(input, e, sizeof e);
            cJSON *password = cJSON_GetObjectItemCaseSensitive(input, "password");
            if (cJSON_IsString(password)) OPENSSL_cleanse(password->valuestring, strlen(password->valuestring));
            cJSON_Delete(input);
            if (code == 200) updates_wake();
            return code == 200 ? json_response(c, 200, ntfy_status()) : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/settings/ntfy/test")) {
            char e[256] = {0};
            cJSON_Delete(input);
            int code = ntfy_test(notify_ntfy_test(), e, sizeof e);
            if (code != 200) return error(c, (unsigned)code, e);
            cJSON *o = cJSON_CreateObject();
            cJSON_AddBoolToObject(o, "sent", true);
            return json_response(c, 200, o);
        }
        if ((get || post) && !strcmp(url, "/api/v1/zero/link")) {
            /* Orbit Zero hands over a provider link it caught (zero_link.c). */
            if (get) return json_response(c, 200, zero_link_status());
            char e[256] = {0};
            int code = zero_link_request(input, e, sizeof e);
            /* The link is a credential: wipe it from the parsed body too. */
            cJSON *link = cJSON_GetObjectItemCaseSensitive(input, "url");
            if (cJSON_IsString(link) && link->valuestring) OPENSSL_cleanse(link->valuestring, strlen(link->valuestring));
            cJSON_Delete(input);
            return code == 202 ? json_response(c, 202, zero_link_status()) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/browser"))
            return json_response(c, 200, browser_status());
        if (post && !strcmp(url, "/api/v1/browser")) {
            char e[256] = {0};
            int code = browser_action(input, e, sizeof e);
            cJSON_Delete(input);
            return code == 202 ? json_response(c, 202, browser_status()) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/bundles"))
            return json_response(c, 200, bundle_status());
        if (post && !strcmp(url, "/api/v1/bundles")) {
            char e[256] = {0};
            int code = bundle_action(input, e, sizeof e);
            cJSON_Delete(input);
            return code == 202 ? json_response(c, 202, bundle_status()) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/support"))
            return json_response(c, 200, support_status());
        if (get && !strcmp(url, "/api/v1/announcements"))
            return json_response(c, 200, announcements_status());
        if (get && !strcmp(url, "/api/v1/diagnostics"))
            return json_response(c, 200, diagnostics_snapshot());
        if (post && !strcmp(url, "/api/v1/diagnostics/export")) {
            char e[256] = {0};
            cJSON *saved = NULL;
            int code = diagnostics_export(input, &saved, e, sizeof e);
            cJSON_Delete(input);
            return code ? error(c, (unsigned)code, e) : json_response(c, 200, saved);
        }
        if (post && !strcmp(url, "/api/v1/diagnostics/client-error")) {
            const char *reason = json_text(input, "reason");
            bool exported = diagnostics_usb_export_error("tv-app", *reason ? reason : "client-error", 0, false);
            cJSON_Delete(input);
            cJSON *o = cJSON_CreateObject();
            cJSON_AddBoolToObject(o, "exported", exported);
            return json_response(c, 200, o);
        }
        if ((get || post) && !strcmp(url, "/api/v1/library")) {
            cJSON_Delete(input);
            return json_response(c, 200, library_snapshot(post));
        }
        if ((get || post) && !strcmp(url, "/api/v1/library/storage")) {
            cJSON_Delete(input);
            return json_response(c, 200, library_storage_snapshot(post));
        }
        if (post && !strcmp(url, "/api/v1/library/actions")) {
            char e[256] = {0};
            int code = library_action(input, e, sizeof e);
            cJSON_Delete(input);
            return code == 202 ? json_response(c, 202, library_snapshot(false))
                               : error(c, (unsigned)code, e);
        }
        if ((get || post) && !strcmp(url, "/api/v1/favorites")) {
            char e[256] = {0};
            pthread_mutex_lock(&orbit.mutex);
            int code = post ? favorite_set_locked(input, e, sizeof e) : 200;
            cJSON *o = code == 200 ? favorites_json_locked() : NULL;
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            return o ? json_response(c, 200, o) : error(c, (unsigned)code, e);
        }
        if ((get || post) && !strcmp(url, "/api/v1/filters")) {
            char e[256] = {0};
            pthread_mutex_lock(&orbit.mutex);
            int code = post ? saved_filters_change_locked(input, e, sizeof e) : 200;
            cJSON *o = code == 200 ? saved_filters_json_locked() : NULL;
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            return o ? json_response(c, 200, o) : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/downloads/clear-history")) {
            char e[256] = {0};
            pthread_mutex_lock(&orbit.mutex);
            int code = history_clear_locked(input, e, sizeof e);
            cJSON *o = code == 200 ? jobs_json_locked() : NULL;
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            return o ? json_response(c, 200, o) : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/custom-sources")) {
            char e[256] = {0};
            int code = custom_sources_action(input, e, sizeof e);
            cJSON_Delete(input);
            return (code == 200 || code == 202) ? json_response(c, (unsigned)code, custom_sources_status())
                                                : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/custom-sources/download")) {
            char e[256] = {0};
            cJSON *direct = NULL;
            int code = custom_sources_download_request(input, &direct, e, sizeof e);
            cJSON_Delete(input);
            if (code == 201 && direct) return json_response(c, 201, direct);
            cJSON_Delete(direct);
            return code == 202 ? json_response(c, 202, custom_sources_download_status())
                               : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/sources")) {
            char e[256] = {0};
            pthread_mutex_lock(&orbit.mutex);
            int code = sources_set_locked(input, e, sizeof e);
            cJSON *o = code == 200 ? sources_json_locked() : NULL;
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            return o ? json_response(c, 200, o) : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/downloads")) {
            pthread_mutex_lock(&orbit.mutex);
            cJSON *o = jobs_json_locked();
            pthread_mutex_unlock(&orbit.mutex);
            return json_response(c, 200, o);
        }
        if (post && !strcmp(url, "/api/v1/downloads")) {
            const cJSON *delivery = cJSON_GetObjectItemCaseSensitive(input, "delivery");
            if (delivery && !cJSON_IsString(delivery)) {
                cJSON_Delete(input);
                return error(c, 400, "Choose direct or torbox delivery.");
            }
            char e[256] = {0};
            Job *j = NULL;
            pthread_mutex_lock(&orbit.mutex);
            int code = job_create_delivery_locked(json_text(input, "releaseId"),
                                         json_text(input, "storageId"), json_text(input, "delivery"), e, sizeof e, &j);
            cJSON *o = NULL;
            if (code == 201) {
                o = cJSON_CreateObject();
                cJSON_AddStringToObject(o, "id", j->id);
            }
            pthread_mutex_unlock(&orbit.mutex);
            cJSON_Delete(input);
            return o ? json_response(c, 201, o) : error(c, (unsigned)code, e);
        }
        if (post && !strcmp(url, "/api/v1/catalog/updates")) {
            char e[256] = {0};
            int code =
                !strcmp(json_text(input, "action"), "refresh") ? catalog_refresh(e, sizeof e) : 400;
            cJSON_Delete(input);
            return code == 202 ? json_response(c, 202, catalog_status())
                               : error(c, (unsigned)code, *e ? e : "Expected refresh action.");
        }
        if (get && !strcmp(url, "/api/v1/updates"))
            return json_response(c, 200, updates_status());
        if (post && !strcmp(url, "/api/v1/updates")) {
            char e[256] = {0};
            int code = updates_action(input, e, sizeof e);
            cJSON_Delete(input);
            return code == 202 ? json_response(c, 202, updates_status())
                               : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/tv-app"))
            return json_response(c, 200, tvapp_status());
        if (get && !strcmp(url, "/api/v1/tv-app/look"))
            return json_response(c, 200, tvapp_look());
        if (post && !strcmp(url, "/api/v1/tv-app/look")) {
            char e[256] = {0};
            int code = tvapp_save_look(input, e, sizeof e);
            cJSON_Delete(input);
            if (code != 200)
                return error(c, (unsigned)code, e);
            cJSON *o = cJSON_CreateObject();
            cJSON_AddBoolToObject(o, "saved", true);
            return json_response(c, 200, o);
        }
        if (post && !strcmp(url, "/api/v1/tv-app")) {
            char e[256] = {0};
            int code = tvapp_action(input, e, sizeof e);
            cJSON_Delete(input);
            return code == 202 ? json_response(c, 202, tvapp_status())
                               : error(c, (unsigned)code, e);
        }
        if (get && !strcmp(url, "/api/v1/autoboot"))
            return json_response(c, 200, autoboot_status());
        if (post && (!strcmp(url, "/api/v1/autoboot") || !strcmp(url, "/api/v1/integrations"))) {
            char e[256] = {0};
            const cJSON *enabled = cJSON_GetObjectItemCaseSensitive(input, "enabled");
            int code = !cJSON_IsBool(enabled) ? 400 :
                !strcmp(url, "/api/v1/integrations")
                    ? integration_set(json_text(input, "manager"), cJSON_IsTrue(enabled), e, sizeof e)
                    : autoboot_set(json_text(input, "manager"), cJSON_IsTrue(enabled), e, sizeof e);
            cJSON_Delete(input);
            if (code == 200)
                return json_response(c, 200, autoboot_status());
            return error(c, (unsigned)code, code == 400 ? "Expected manager and enabled." : e);
        }
        if (post && !strncmp(url, "/api/v1/downloads/", 18)) {
            char id[24] = {0}, action[24] = {0}, trailing;
            int parsed = sscanf(url + 18, "%23[^/]/%23[^/]%c", id, action, &trailing);
            if (parsed != 2) {
                cJSON_Delete(input);
                return error(c, 404, "Unknown download action.");
            }
            char e[256] = {0};
            if (!strncmp(action, "install-", 8) || !strncmp(action, "check-", 6) ||
                !strcmp(action, "scan-library") || !strcmp(action, "check-packages")) {
                cJSON_Delete(input);
                pthread_mutex_lock(&orbit.mutex);
                Job *job = job_find(id);
                bool complete = job && !strcmp(job->status, "complete");
                if (complete && strcmp(job->delivery, "stream")) packages_completed(job, id, job->output[0] ? job->output : job->filename, false);
                pthread_mutex_unlock(&orbit.mutex);
                if (!complete) return error(c, 409, "Finish downloading before installing or scanning the game.");
                int code = packages_download_action(id, action, e, sizeof e);
                if (code != 202) return error(c, (unsigned)code, e);
                pthread_mutex_lock(&orbit.mutex); cJSON *jobs = jobs_json_locked(); pthread_mutex_unlock(&orbit.mutex);
                return json_response(c, 200, jobs);
            }
            if (!strcmp(action, "replace-link")) {
                int code = links_replace_request(id, input, e, sizeof e);
                cJSON_Delete(input);
                return code == 202 ? json_response(c, 202, links_status()) : error(c, (unsigned)code, e);
            }
            if (!strcmp(action, "refresh-link")) {
                cJSON_Delete(input);
                input = cJSON_CreateObject();
                cJSON_AddStringToObject(input, "action", "refresh");
                cJSON_AddStringToObject(input, "jobId", id);
                int code = browser_action(input, e, sizeof e);
                cJSON_Delete(input);
                if (code != 202) return error(c, (unsigned)code, e);
                pthread_mutex_lock(&orbit.mutex);
                cJSON *jobs = jobs_json_locked();
                pthread_mutex_unlock(&orbit.mutex);
                return json_response(c, 200, jobs);
            }
            pthread_mutex_lock(&orbit.mutex);
            Job *j = job_find(id);
            int code =
                j ? !strcmp(action, "archive-password") ? job_password_locked(j, json_text(input, "password"), e, sizeof e) : job_action_locked(
                        j, action,
                        cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(input, "deletePartial")), e,
                        sizeof e)
                  : 404;
            char resume_notice[512] = "";
            if (code == 200 && j && (!strcmp(action, "resume") || !strcmp(action, "retry")) &&
                orbit.download_notifications && j->received > 0) {
                char title[384] = "";
                release_download_title(&j->release, title, sizeof title);
                if (!title[0]) copy_text(title, sizeof title, j->filename);
                unsigned pct = j->total > 0
                                   ? (unsigned)((uint64_t)j->received * 100ULL / (uint64_t)j->total)
                                   : 0;
                if (j->total > 0 && j->received < j->total && pct >= 100) pct = 99;
                snprintf(resume_notice, sizeof resume_notice, "Resuming: %s (%u%%)", title, pct);
            }
            cJSON *o = code == 200 ? jobs_json_locked() : NULL;
            pthread_mutex_unlock(&orbit.mutex);
            if (resume_notice[0]) notify_console(resume_notice);
            cJSON_Delete(input);
            return o ? json_response(c, 200, o)
                     : error(c, (unsigned)code, j ? e : "Unknown download.");
        }
        cJSON_Delete(input);
        return error(c, 404, "Unknown endpoint.");
    }
    cJSON_Delete(input);
    if (!get)
        return error(c, 405, "Method not supported.");
    const char *path = !strcmp(url, "/") ? "/index.html" : url;
    for (size_t i = 0; i < sizeof assets / sizeof assets[0]; i++)
        if (!strcmp(path, assets[i].path))
            return asset_response(c, &assets[i]);
    return error(c, 404, "Not found.");
}
static enum MHD_Result handle(void *cls, struct MHD_Connection *c, const char *url,
                              const char *method, const char *version, const char *data,
                              size_t *size, void **con_cls) {
    (void)cls;
    (void)version;
    if (!*con_cls) {
        Request *r = calloc(1, sizeof *r);
        if (!r) return MHD_NO;
        /* The TV app's look copy holds up to 16 KB of JSON, sent as a string. */
        r->limit = url && !strcmp(url, "/api/v1/tv-app/look") ? 40 * 1024 : 4096;
        if (url && !strcmp(url,"/api/v1/receive/chunk") && authorized(c) && large_requests < 2) {
            r->large = true; large_requests++; r->limit = ORBIT_RECEIVE_CHUNK;
        } else if (url && !strcmp(url, "/api/v1/custom-sources/upload") && authorized(c) && large_requests < 2) {
            r->large = true; large_requests++; r->limit = 16U * 1024U * 1024U;
        } else if (url && !strcmp(url, "/api/v1/links") && authorized(c)) {
            r->limit = ORBIT_LINKS_BODY; /* Up to 20 pasted links. */
        } else if (url && !strcmp(url, "/api/v1/space") && authorized(c)) {
            r->limit = SPACE_BODY; /* Up to 128 items to delete. */
        }
        r->body = malloc(r->limit + 1);
        if (!r->body) { if(r->large)large_requests--; free(r); return MHD_NO; }
        r->body[0] = 0; *con_cls = r; return MHD_YES;
    }
    Request *r = *con_cls;
    if (*size) {
        if (*size > r->limit - r->length)
            r->too_large = true;
        else {
            memcpy(r->body + r->length, data, *size);
            r->length += *size;
            r->body[r->length] = 0;
        }
        *size = 0;
        return MHD_YES;
    }
    if (r->too_large)
        return error(c, 413, "Request body is too large.");
    const bool mutation = !strcmp(method, "POST");
    if (mutation && !power_request_begin()) return error(c, 503, "Orbit is stopping.");
    /* Paths only: never query strings, bodies or tokens. */
    const bool traced = strncmp(url, "/api/v1/art/", 12) && strcmp(url, "/api/v1/browser") &&
                        strcmp(url, "/api/v1/downloads") && strcmp(url, "/api/v1/health");
    if (traced || mutation) orbit_trace("request %s %.60s", method, url);
    enum MHD_Result result = route(c, url, method, r);
    if (traced || mutation) orbit_trace("request done %.60s", url);
    if (mutation) power_request_end();
    return result;
}
static void completed(void *cls, struct MHD_Connection *c, void **con_cls,
                      enum MHD_RequestTerminationCode reason) {
    (void)cls;
    (void)c;
    (void)reason;
    Request *r = *con_cls;
    if (r) { if(r->body){OPENSSL_cleanse(r->body,r->length);free(r->body);} if(r->large)large_requests--; }
    free(r);
    *con_cls = NULL;
}
/* Accepted connections inherit the listener's receive buffer, which bounds
 * the TCP window a computer can fill before waiting for an acknowledgement.
 * The console's 64 KiB default limits Orbit Zero uploads to 64 KiB per round
 * trip. Ask for more and let the OS decide the cap: the console grants a
 * 1 MiB request as 512 KiB. A refused size falls back; nothing is reduced.
 * Desktop builds keep the host's automatic tuning. */
static void listener_tune(int fd) {
    if (fd < 0) return;
    int original = 0, actual = 0;
    socklen_t length = sizeof original;
    if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &original, &length)) return;
#if !defined(ORBIT_DESKTOP) || defined(ORBIT_TEST)
    for (int size = 2 * 1024 * 1024; size >= 256 * 1024 && size > original; size /= 2)
        if (!setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size)) break;
    int snd_orig = 0;
    socklen_t snd_len = sizeof snd_orig;
    if (!getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd_orig, &snd_len)) {
        for (int size = 512 * 1024; size >= 256 * 1024 && size > snd_orig; size /= 2)
            if (!setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size)) break;
    }
#endif
    length = sizeof actual;
    atomic_store(&listener_receive_buffer,
                 getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &actual, &length) ? original : actual);
}
/* One owner drives and rebuilds the HTTP daemon. An internal MHD thread can
 * survive a lost listener without reopening it; stopping that thread also
 * depends on its old wake socket. External polling gives us a bounded wait
 * and lets the same owner tear down stale connections before rebinding.
 * Creating our own socket preserves the real bind/listen errno (MHD's error
 * cleanup overwrites errno with EBADF) and keeps listen_fd ownership explicit. */
static struct MHD_Daemon *listen_start(int *out_errno) {
    if (out_errno) *out_errno = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        if (out_errno) *out_errno = errno;
        return NULL;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    listener_tune(fd);
    struct sockaddr_in bind_address = {0};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = htons((uint16_t)orbit.port);
    bind_address.sin_addr.s_addr =
        htonl(orbit.desktop && !orbit.listen_all ? INADDR_LOOPBACK : INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&bind_address, sizeof bind_address) != 0 ||
        listen(fd, 32) != 0) {
        int err = errno;
        close(fd);
        if (out_errno) *out_errno = err;
        return NULL;
    }
    struct MHD_Daemon *d = MHD_start_daemon(
        MHD_NO_FLAG, (uint16_t)orbit.port, NULL, NULL, handle, NULL,
        MHD_OPTION_LISTEN_SOCKET, fd, MHD_OPTION_CONNECTION_LIMIT, 32U,
        MHD_OPTION_CONNECTION_TIMEOUT, 30U, MHD_OPTION_CONNECTION_MEMORY_LIMIT, (size_t)32768,
        MHD_OPTION_NOTIFY_COMPLETED, completed, NULL, MHD_OPTION_END);
    if (!d) {
        int err = errno;
        close(fd);
        if (out_errno) *out_errno = err;
        return NULL;
    }
    daemon_listen_fd = fd;
    return d;
}
static bool listener_address(int fd) {
    struct sockaddr_in address = {0};
    socklen_t size = sizeof address;
    return getsockname(fd, (struct sockaddr *)&address, &size) == 0 &&
           address.sin_family == AF_INET && address.sin_port == htons((uint16_t)orbit.port) &&
           address.sin_addr.s_addr ==
               htonl(orbit.desktop && !orbit.listen_all ? INADDR_LOOPBACK : INADDR_ANY);
}
static bool listener_valid(void) {
    const union MHD_DaemonInfo *info =
        MHD_get_daemon_info(daemon_handle, MHD_DAEMON_INFO_LISTEN_FD);
    if (!info || info->listen_fd == MHD_INVALID_SOCKET)
        return false;
    int listening = 0;
    socklen_t size = sizeof listening;
    return getsockopt(info->listen_fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &size) == 0 &&
           listening && listener_address(info->listen_fd);
}
/* A stale socket may still report SO_ACCEPTCONN after the network stack resets.
 * Test the kernel's loopback handshake, not an HTTP response: a busy route or
 * slow disk must not be mistaken for listener loss. Resource exhaustion and a
 * full backlog are inconclusive; only a refused connection counts as dead. */
static bool listener_refused(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return false;
    }
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)orbit.port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int result = connect(fd, (const struct sockaddr *)&address, sizeof address);
    int error = result == 0 ? 0 : errno;
    if (error == EINPROGRESS || error == EWOULDBLOCK) {
        struct pollfd event = {.fd = fd, .events = POLLOUT};
        socklen_t size = sizeof error;
        error = 0;
        if (poll(&event, 1, 50) > 0 &&
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0)
            error = 0;
    }
    close(fd);
    return error == ECONNREFUSED;
}
/* Whether fd is still an unconnected socket that listen_stop() may safely close.
 * After a PS4 Rest Mode / network reset, both getsockname() and SO_ACCEPTCONN
 * can fail on the stale listener even though it still holds port 34177 in the
 * kernel. Checking fstat(S_ISSOCK) + unconnected peer + not pkg_stream's port
 * ensures we always release port 34177 without ever closing an unrelated fd. */
static bool socket_can_close(int fd) {
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISSOCK(st.st_mode)) return false;
    struct sockaddr_storage peer;
    socklen_t plen = sizeof peer;
    if (getpeername(fd, (struct sockaddr *)&peer, &plen) == 0) return false;
    struct sockaddr_in self = {0};
    socklen_t slen = sizeof self;
    int stream_port = pkg_stream_port();
    if (stream_port > 0 && getsockname(fd, (struct sockaddr *)&self, &slen) == 0 &&
        self.sin_family == AF_INET && self.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        self.sin_port == htons((uint16_t)stream_port))
        return false;
    return true;
}
static void listen_stop(void) {
    if (!daemon_handle) return;
    int saved = daemon_listen_fd;
    daemon_listen_fd = -1;
    /* Detach the listener first: MHD aborts if it closes an already-invalid
     * listen FD. Then always close our detached socket so port 34177 is freed
     * before rebinding even if getsockname()/SO_ACCEPTCONN failed after sleep. */
    int fd = MHD_quiesce_daemon(daemon_handle);
    MHD_stop_daemon(daemon_handle);
    daemon_handle = NULL;
    if (fd != MHD_INVALID_SOCKET) {
        if (socket_can_close(fd)) close(fd);
    } else if (saved >= 0 && listener_address(saved)) {
        close(saved);
    }
}
static void retry_wait(unsigned milliseconds) {
    while (milliseconds && !atomic_load(&api_stopping)) {
        unsigned step = milliseconds < 100 ? milliseconds : 100;
        struct timespec delay = {.tv_nsec = (long)step * 1000000};
        nanosleep(&delay, NULL);
        milliseconds -= step;
    }
}
static void *api_worker(void *unused) {
    (void)unused;
    time_t next_check = 0;
    unsigned refused = 0, retry_ms = 500;
    bool recovering = false;
    while (!atomic_load(&api_stopping)) {
        if (!daemon_handle) {
            retry_wait(retry_ms);
            if (atomic_load(&api_stopping)) break;
            int err = 0;
            daemon_handle = listen_start(&err);
            if (!daemon_handle) {
                orbit_trace("listener-recovery: rebind failed errno=%d", err);
                /* Once per failing streak: why the port can't be opened again. */
                if (retry_ms == 500) diagnostics_stage("listener-recovery", "error", err);
                retry_ms = retry_ms < 8000 ? retry_ms * 2 : 8000;
                continue;
            }
            retry_ms = 500;
            refused = 0;
            next_check = 0;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        bool healthy = true;
        if (now.tv_sec >= next_check) {
            next_check = now.tv_sec + 2;
            healthy = listener_valid();
            if (healthy) {
                refused = listener_refused() ? refused + 1 : 0;
                healthy = refused < 3;
            }
        }
        if (healthy && MHD_run_wait(daemon_handle, 250) == MHD_YES) {
            if (recovering) {
                orbit_trace("listener-recovery: ok");
                diagnostics_stage("listener-recovery", "ok", 0);
                recovering = false;
            }
            continue;
        }
        if (!recovering) {
            orbit_trace("listener-recovery: started (healthy=%d refused=%u)", healthy ? 1 : 0,
                        refused);
            diagnostics_stage("listener-recovery", "started", 0);
        }
        recovering = true;
        listen_stop();
    }
    listen_stop();
    return NULL;
}
int api_start(void) {
    if (api_thread_started) return -1;
    daemon_handle = listen_start(NULL);
    if (!daemon_handle) return -1;
    atomic_store(&api_stopping, false);
    pthread_attr_t attr;
    if (pthread_attr_init(&attr)) {
        listen_stop();
        return -1;
    }
    int result = pthread_attr_setstacksize(&attr, ORBIT_THREAD_STACK);
    if (!result) result = pthread_create(&api_thread, &attr, api_worker, NULL);
    pthread_attr_destroy(&attr);
    if (result) {
        listen_stop();
        return -1;
    }
    api_thread_started = true;
    return 0;
}
void api_stop(void) {
    if (!api_thread_started) return;
    atomic_store(&api_stopping, true);
    pthread_join(api_thread, NULL);
    api_thread_started = false;
    catalog_cache_clear();
    announcements_stop();
}
