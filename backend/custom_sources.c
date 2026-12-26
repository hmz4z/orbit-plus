#include "custom_sources.h"
#include "debrid.h"
#include "https.h"
#include "links.h"
#include "packages.h"
#include "provider_network.h"
#include <archive.h>
#include <archive_entry.h>
#include <ctype.h>
#include <curl/curl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CUSTOM_SOURCES_MAX 32
#define CUSTOM_SOURCE_MAX_BYTES (16U * 1024U * 1024U)
#define CUSTOM_SOURCE_SHARD_MAX (8U * 1024U * 1024U)
#define CUSTOM_RELEASE_CACHE 256
#define CUSTOM_CHECK_INTERVAL (6 * 3600)
#define CUSTOM_MAX_INDEX_FILES 256

typedef struct {
    char id[64];
    char file_key[40];
    char name[128];
    char version[64];
    char previous_version[64];
    char description[256];
    char publisher[128];
    char url[2048];
    char origin[16]; /* "url" | "usb" | "upload" */
    char kind[16];   /* "gssource" | "json" */
    char etag[256];
    char modified[128];
    char file_hash[65];
    char error[256];
    bool enabled;
    bool updated_recently;
    bool url_cleared;
    time_t added_at;
    time_t updated_at;
    time_t checked_at;
    int title_count;
    int release_count;
} CustomSourceMeta;

typedef struct {
    size_t source_idx;
    char key[24];       /* "cs-<16hex>" per source/CUSA row */
    char group_key[24]; /* "cs-<16hex>" merged across sources & regions by normalized title */
    char title_id[16];
    char region[8];
    char version[32];
    uint16_t release_count;
    uint8_t kind_mask; /* 1 base, 2 update, 4 dlc, 8 backport, 16 other */
    int64_t size_bytes;
    char *title;
    char *icon;
    char *packages_file;
    char *raw_key;
} CustomTitle;

typedef struct {
    char *data;
    size_t len, cap;
} StrBuf;

typedef struct {
    CustomTitle *items;
    size_t count, cap;
} TitleVec;

typedef struct {
    char release_id[24];
    Release release;
    uint64_t stamp;
} CachedRelease;

typedef struct {
    bool active;
    int kind; /* 1 add-url, 2 refresh-one, 3 refresh-all */
    char target_id[64];
    char url[2048];
    char name_hint[128];
} SyncTask;

static struct {
    pthread_mutex_t mutex;
    pthread_cond_t wake;
    pthread_t thread, dl_thread;
    bool loaded, started, dl_started, stop;
    int dir_fd;
    unsigned revision;
    CustomSourceMeta sources[CUSTOM_SOURCES_MAX];
    size_t source_count;
    CustomTitle *titles;
    size_t title_count;
    CachedRelease cache[CUSTOM_RELEASE_CACHE];
    uint64_t cache_clock;
    SyncTask pending;
    char task_state[16]; /* "idle" | "working" | "done" | "error" */
    char task_message[256];
    time_t next_check;
    struct {
        pthread_mutex_t lock;
        pthread_cond_t wake;
        bool pending;
        char state[16]; /* "idle" | "checking" | "queued" | "failed" */
        char message[256];
        char release_id[24];
        char job_id[24];
        Release release;
        Storage drive;
        bool auto_install;
        bool has_auto_install;
    } dl;
} cs = {
    .mutex = PTHREAD_MUTEX_INITIALIZER,
    .wake = PTHREAD_COND_INITIALIZER,
    .dir_fd = -1,
    .revision = 1,
    .task_state = "idle",
    .dl = {
        .lock = PTHREAD_MUTEX_INITIALIZER,
        .wake = PTHREAD_COND_INITIALIZER,
        .state = "idle",
    },
};

/* ---- String buffer & hashing helpers ---- */

static bool sb_grow(StrBuf *sb, size_t need) {
    if (sb->len + need + 1 <= sb->cap) return true;
    size_t next = sb->cap ? sb->cap * 2 : 4096;
    while (next < sb->len + need + 1) {
        if (next > SIZE_MAX / 2) return false;
        next *= 2;
    }
    char *p = realloc(sb->data, next);
    if (!p) return false;
    sb->data = p;
    sb->cap = next;
    return true;
}

static bool sb_append(StrBuf *sb, const char *s, size_t n) {
    if (!sb_grow(sb, n)) return false;
    if (n) memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = 0;
    return true;
}

static bool sb_str(StrBuf *sb, const char *s) {
    return sb_append(sb, s, strlen(s));
}

static bool sb_json_str(StrBuf *sb, const char *s) {
    if (!sb_append(sb, "\"", 1)) return false;
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"' || c == '\\') {
                char esc[2] = {'\\', (char)c};
                if (!sb_append(sb, esc, 2)) return false;
            } else if (c == '\b') {
                if (!sb_str(sb, "\\b")) return false;
            } else if (c == '\f') {
                if (!sb_str(sb, "\\f")) return false;
            } else if (c == '\n') {
                if (!sb_str(sb, "\\n")) return false;
            } else if (c == '\r') {
                if (!sb_str(sb, "\\r")) return false;
            } else if (c == '\t') {
                if (!sb_str(sb, "\\t")) return false;
            } else if (c < 0x20 || c == 0x7f) {
                char esc[7];
                snprintf(esc, sizeof esc, "\\u%04x", c);
                if (!sb_append(sb, esc, 6)) return false;
            } else {
                if (!sb_append(sb, (const char *)&c, 1)) return false;
            }
        }
    }
    return sb_append(sb, "\"", 1);
}

static bool sha256_bytes(const void *data, size_t len, char out[65]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned n = 0;
    if (!EVP_Digest(data ? data : "", len, digest, &n, EVP_sha256(), NULL) || n != 32)
        return false;
    for (unsigned i = 0; i < 32; i++) snprintf(out + 2 * i, 3, "%02x", digest[i]);
    return true;
}

static void short_hash(const char *material, char out[17]) {
    char full[65] = "0000000000000000";
    sha256_bytes(material, strlen(material), full);
    memcpy(out, full, 16);
    out[16] = 0;
}

static char *xstrdup(const char *s) {
    if (!s || !*s) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

static bool ends_with_nocase(const char *s, const char *suffix) {
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && !strcasecmp(s + a - b, suffix);
}

static const char *json_str_any(const cJSON *o, const char *const *keys, size_t count) {
    for (size_t i = 0; i < count; i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, keys[i]);
        if (cJSON_IsString(v) && v->valuestring && *v->valuestring)
            return v->valuestring;
    }
    return "";
}

static int64_t json_i64_any(const cJSON *o, const char *const *keys, size_t count) {
    for (size_t i = 0; i < count; i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, keys[i]);
        if (cJSON_IsNumber(v) && isfinite(v->valuedouble) && v->valuedouble > 0 &&
            v->valuedouble <= 9007199254740991.0)
            return (int64_t)floor(v->valuedouble);
    }
    return 0;
}

static const char *skip_rel_prefix(const char *p) {
    while (p && (*p == '/' || (*p == '.' && p[1] == '/'))) {
        if (*p == '/') p++;
        else p += 2;
    }
    return p ? p : "";
}

void custom_sources_normalize_title(const char *raw, char *out, size_t cap) {
    if (!cap) return;
    out[0] = 0;
    if (!raw || !*raw) return;
    size_t used = 0;
    bool need_space = false;
    for (const unsigned char *p = (const unsigned char *)raw; *p && used + 1 < cap; ) {
        /* Strip UTF-8 ™ (E2 84 A2), ® (C2 AE), © (C2 A9), ’ (E2 80 99), ‘ (E2 80 98). */
        if (p[0] == 0xE2 && p[1] == 0x84 && p[2] == 0xA2) { p += 3; continue; }
        if (p[0] == 0xC2 && (p[1] == 0xAE || p[1] == 0xA9)) { p += 2; continue; }
        if (p[0] == 0xE2 && p[1] == 0x80 && (p[2] == 0x99 || p[2] == 0x98)) { p += 3; continue; }
        /* Treat UTF-8 NBSP (C2 A0) and en/em-dash (E2 80 93 / 94) as separators. */
        if (p[0] == 0xC2 && p[1] == 0xA0) { if (used) need_space = true; p += 2; continue; }
        if (p[0] == 0xE2 && p[1] == 0x80 && (p[2] == 0x93 || p[2] == 0x94)) {
            if (used) need_space = true;
            p += 3;
            continue;
        }
        if (*p == '\'' || *p == '`') { p++; continue; }
        if (*p < 0x80) {
            if (isalnum(*p)) {
                if (need_space && used + 2 < cap) out[used++] = ' ';
                need_space = false;
                out[used++] = (char)tolower(*p);
            } else if (used) {
                need_space = true;
            }
            p++;
        } else {
            if (need_space && used + 2 < cap) out[used++] = ' ';
            need_space = false;
            size_t seq = (*p & 0xE0) == 0xC0 ? 2 : (*p & 0xF0) == 0xE0 ? 3 : (*p & 0xF8) == 0xF0 ? 4 : 1;
            if (used + seq >= cap) break;
            for (size_t k = 0; k < seq && *p; k++) out[used++] = (char)*p++;
        }
    }
    out[used] = 0;
    if (used > 4 && (!strcmp(out + used - 4, " ps4") || !strcmp(out + used - 4, " ps5"))) {
        used -= 4;
        out[used] = 0;
    }
    while (used && out[used - 1] == ' ') out[--used] = 0;
}

static void compute_group_key(CustomTitle *t) {
    char norm[256] = "";
    custom_sources_normalize_title(t->title, norm, sizeof norm);
    char mat[300], hash[17];
    if (norm[0]) {
        snprintf(mat, sizeof mat, "title\n%s", norm);
        short_hash(mat, hash);
        snprintf(t->group_key, sizeof t->group_key, "cs-%s", hash);
    } else if (t->title_id[0]) {
        snprintf(mat, sizeof mat, "tid\n%s", t->title_id);
        short_hash(mat, hash);
        snprintf(t->group_key, sizeof t->group_key, "cs-%s", hash);
    } else {
        copy_text(t->group_key, sizeof t->group_key, t->key);
    }
}

static void sanitize_slug(const char *raw, char *out, size_t cap) {
    size_t used = 0;
    for (const unsigned char *p = (const unsigned char *)(raw ? raw : ""); *p && used + 1 < cap; p++) {
        if (isalnum(*p) || *p == '.' || *p == '_' || *p == '-') out[used++] = (char)*p;
        else if (*p == ' ' || *p == '/' || *p == ':') out[used++] = '-';
    }
    while (used && (out[used - 1] == '.' || out[used - 1] == '-')) used--;
    out[used] = 0;
    if (!used || !strcmp(out, ".") || !strcmp(out, "..")) {
        char h[17];
        short_hash(raw ? raw : "source", h);
        snprintf(out, cap, "source-%s", h);
    }
}

static void extract_cusa_or_tid(const char *text, char out[16]) {
    out[0] = 0;
    if (!text || !*text) return;
    static const char *const prefixes[] = {"CUSA", "PPSA", "SLES", "SCUS", "SLUS", "SCES", "SLPM", "SCPS", "NPEA", "NPUA"};
    for (size_t i = 0; i < sizeof prefixes / sizeof prefixes[0]; i++) {
        const char *p = text;
        while ((p = strstr(p, prefixes[i])) != NULL) {
            if (p != text && isalnum((unsigned char)p[-1])) { p += 4; continue; }
            bool digits = true;
            for (int k = 4; k < 9; k++)
                if (!isdigit((unsigned char)p[k])) { digits = false; break; }
            if (digits && !isalnum((unsigned char)p[9])) {
                memcpy(out, p, 9);
                out[9] = 0;
                return;
            }
            p += 4;
        }
    }
}

static void normalize_region(const char *raw, char out[8]) {
    out[0] = 0;
    if (!raw || !*raw) return;
    while (*raw == ' ') raw++;
    if (!strcasecmp(raw, "EU") || !strcasecmp(raw, "EUR") || !strcasecmp(raw, "Europe"))
        copy_text(out, 8, "EUR");
    else if (!strcasecmp(raw, "US") || !strcasecmp(raw, "USA") || !strcasecmp(raw, "Americas"))
        copy_text(out, 8, "USA");
    else if (!strcasecmp(raw, "JP") || !strcasecmp(raw, "JPN") || !strcasecmp(raw, "Japan"))
        copy_text(out, 8, "JPN");
    else if (!strcasecmp(raw, "AS") || !strcasecmp(raw, "ASIA") || !strcasecmp(raw, "Asia"))
        copy_text(out, 8, "ASIA");
    else {
        size_t n = 0;
        for (const unsigned char *p = (const unsigned char *)raw; *p && n < 7; p++)
            if (isalnum(*p)) out[n++] = (char)toupper(*p);
        out[n] = 0;
    }
}

static bool valid_sha256_str(const char *raw, char out[65]) {
    out[0] = 0;
    if (!raw || strlen(raw) != 64) return false;
    for (int i = 0; i < 64; i++) {
        if (!isxdigit((unsigned char)raw[i])) return false;
        out[i] = (char)tolower((unsigned char)raw[i]);
    }
    out[64] = 0;
    return true;
}

static uint8_t kind_bit(const char *kind) {
    if (!kind || !*kind) return 16;
    if (!strcasecmp(kind, "base") || !strcasecmp(kind, "game")) return 1;
    if (!strcasecmp(kind, "update") || !strcasecmp(kind, "patch")) return 2;
    if (!strcasecmp(kind, "dlc") || !strcasecmp(kind, "addon")) return 4;
    if (!strcasecmp(kind, "backport")) return 8;
    return 16;
}

static const char *kind_label(const char *kind) {
    if (!kind || !*kind) return "Package";
    if (!strcasecmp(kind, "base") || !strcasecmp(kind, "game")) return "Base game";
    if (!strcasecmp(kind, "update") || !strcasecmp(kind, "patch")) return "Update";
    if (!strcasecmp(kind, "dlc") || !strcasecmp(kind, "addon")) return "DLC";
    if (!strcasecmp(kind, "backport")) return "Backport";
    return kind;
}

/* ---- Disk storage helpers ---- */

static int ensure_cs_dir_locked(void) {
    if (cs.dir_fd >= 0) return 0;
    if (orbit.state_fd < 0) return -1;
    if (mkdirat(orbit.state_fd, "custom-sources", 0755) && errno != EEXIST)
        return -1;
    cs.dir_fd = openat(orbit.state_fd, "custom-sources", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    return cs.dir_fd >= 0 ? 0 : -1;
}

static int write_atomic_at(int dir_fd, const char *name, const void *data, size_t len) {
    if (dir_fd < 0) return -1;
    char tmp[64];
    snprintf(tmp, sizeof tmp, "%s.tmp", name);
    int fd = openat(dir_fd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    size_t written = 0;
    int rc = 0;
    while (written < len) {
        ssize_t w = write(fd, (const unsigned char *)data + written, len - written);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { rc = -1; break; }
        written += (size_t)w;
    }
    if (!rc && fsync(fd)) rc = -1;
    if (close(fd)) rc = -1;
    if (!rc) rc = renameat(dir_fd, tmp, dir_fd, name);
    if (!rc) (void)fsync(dir_fd);
    if (rc) unlinkat(dir_fd, tmp, 0);
    return rc;
}

static unsigned char *read_fd_bounded(int fd, size_t max_bytes, size_t *out_len) {
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > max_bytes)
        return NULL;
    size_t n = (size_t)st.st_size;
    unsigned char *buf = malloc(n + 1);
    if (!buf) return NULL;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { free(buf); return NULL; }
        got += (size_t)r;
    }
    buf[n] = 0;
    if (out_len) *out_len = n;
    return buf;
}

static void title_free(CustomTitle *t) {
    free(t->title);
    free(t->icon);
    free(t->packages_file);
    free(t->raw_key);
    memset(t, 0, sizeof *t);
}

static void title_vec_free(TitleVec *v) {
    for (size_t i = 0; i < v->count; i++) title_free(&v->items[i]);
    free(v->items);
    v->items = NULL;
    v->count = v->cap = 0;
}

static bool title_vec_push(TitleVec *v, CustomTitle *item) {
    if (v->count >= v->cap) {
        size_t next = v->cap ? v->cap * 2 : 64;
        CustomTitle *p = realloc(v->items, next * sizeof *p);
        if (!p) return false;
        v->items = p;
        v->cap = next;
    }
    v->items[v->count++] = *item;
    memset(item, 0, sizeof *item);
    return true;
}

static bool is_zip_magic(const unsigned char *data, size_t size) {
    return size >= 4 && data[0] == 'P' && data[1] == 'K' &&
           ((data[2] == 3 && data[3] == 4) || (data[2] == 5 && data[3] == 6));
}

static bool custom_source_url_allowed(const char *url);

static bool known_default_update_url(const char *source_id, char *out, size_t cap) {
    if (out && cap) out[0] = 0;
    (void)source_id;
    return false;
}

/* ---- URL classification and provider normalization ---- */

static bool is_alnum_span(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i])) return false;
    return n > 0;
}

static bool host_is_or_under(const char *host, const char *domain) {
    if (!host || !*host) return false;
    size_t hn = strlen(host), dn = strlen(domain);
    return (hn == dn && !strcasecmp(host, domain)) ||
           (hn > dn + 1 && host[hn - dn - 1] == '.' && !strcasecmp(host + hn - dn, domain));
}

static bool is_known_landing_host(const char *host) {
    static const char *const hosts[] = {
        "mocha.my", "filekeeper.net", "mediafire.com", "mega.nz", "mega.co.nz",
        "qiwi.gg", "buzzheavier.com", "pixeldrain.com", "drive.google.com",
        "gofile.io", "send.cm", "terabox.com", "1024tera.com", "modsfire.com",
        "userscloud.com", "uploadhaven.com", "mixdrop.co", "dropbox.com", "1cloudfile.com"
    };
    for (size_t i = 0; i < sizeof hosts / sizeof hosts[0]; i++)
        if (host_is_or_under(host, hosts[i])) return true;
    return false;
}

/* Strips trailing '?' left on 1fichier links by scrapers and verifies scheme. */
static void normalize_url_text(const char *raw, char *out, size_t cap) {
    out[0] = 0;
    if (!raw) return;
    while (*raw && isspace((unsigned char)*raw)) raw++;
    copy_text(out, cap, raw);
    size_t n = strlen(out);
    while (n && isspace((unsigned char)out[n - 1])) out[--n] = 0;
    if (!strncasecmp(out, "https://1fichier.com/?", 22) && n > 22 && out[n - 1] == '?')
        out[--n] = 0;
}

static void clean_custom_filename(const char *raw, char *out, size_t cap) {
    out[0] = 0;
    if (!raw || !*raw) return;
    const char *base = raw;
    for (const char *p = raw; *p; p++)
        if (*p == '/' || *p == '\\') base = p + 1;
    char tmp[256];
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)base; *p && n + 1 < sizeof tmp; p++) {
        if (*p < 32 || *p == 127) continue;
        char c = strchr("\"*:<>?|", *p) ? '_' : (char)*p;
        if (c == '.' && n && tmp[n - 1] == '.') continue;
        tmp[n++] = c;
    }
    tmp[n] = 0;
    while (*tmp == ' ' || *tmp == '.') memmove(tmp, tmp + 1, strlen(tmp));
    n = strlen(tmp);
    while (n && (tmp[n - 1] == ' ' || tmp[n - 1] == '.')) tmp[--n] = 0;
    if (n && n < cap) copy_text(out, cap, tmp);
    else if (n >= cap) {
        const char *dot = strrchr(tmp, '.');
        size_t ext = dot && strlen(dot) <= 12 && dot != tmp ? strlen(dot) : 0;
        size_t keep = cap - 1 - ext;
        if (keep > 0) memcpy(out, tmp, keep);
        if (ext) memcpy(out + keep, tmp + n - ext, ext);
        out[keep + ext] = 0;
    }
}

static void fill_custom_format(Release *r, const char *default_fmt) {
    r->compression[0] = 0;
    r->archive_unverified = false;
    if (r->filename[0]) {
        link_kind(r);
        if (!strcmp(r->format, "File") && default_fmt && *default_fmt)
            copy_text(r->format, sizeof r->format, default_fmt);
        return;
    }
    copy_text(r->format, sizeof r->format, default_fmt && *default_fmt ? default_fmt : "Unknown");
}

typedef struct {
    char mode[16];     /* "provider" | "direct" | "external" */
    char source[16];   /* "vikingfile"|"akirabox"|"datanodes"|"1fichier"|"archive"|"custom" */
    char provider[64]; /* Human display name */
    char hoster[64];
    char clean_url[2048];
    char inferred_name[160];
} PkgClass;

static void classify_pkg_url(const char *raw_url, const char *access_type, const char *raw_hoster,
                             const char *source_name, PkgClass *out) {
    memset(out, 0, sizeof *out);
    normalize_url_text(raw_url, out->clean_url, sizeof out->clean_url);
    copy_text(out->mode, sizeof out->mode, "external");
    copy_text(out->hoster, sizeof out->hoster, raw_hoster);
    copy_text(out->provider, sizeof out->provider, *raw_hoster ? raw_hoster : source_name);

    if (!out->clean_url[0]) return;
#ifdef ORBIT_TEST
    const bool scheme_ok = !strncmp(out->clean_url, "https://", 8) || !strncmp(out->clean_url, "http://127.0.0.1:", 17);
#else
    const bool scheme_ok = !strncmp(out->clean_url, "https://", 8);
#endif
    if (!scheme_ok) return;

    CURLU *cu = curl_url();
    char *host = NULL, *path = NULL, *query = NULL;
    if (!cu || curl_url_set(cu, CURLUPART_URL, out->clean_url, 0) ||
        curl_url_get(cu, CURLUPART_HOST, &host, 0) || !host) {
        curl_free(host); curl_free(path); curl_free(query);
        if (cu) curl_url_cleanup(cu);
        return;
    }
    curl_url_get(cu, CURLUPART_PATH, &path, 0);
    curl_url_get(cu, CURLUPART_QUERY, &query, 0);
    if (!out->hoster[0]) copy_text(out->hoster, sizeof out->hoster, host);
    const char *p = path ? path : "/";

    if (!strcmp(host, "vikingfile.com") || !strcmp(host, "vik1ngfile.site") || !strcmp(host, "vik1ngf1le.online")) {
        if (!strncmp(p, "/f/", 3) && strlen(p + 3) == 10 && is_alnum_span(p + 3, 10)) {
            copy_text(out->mode, sizeof out->mode, "provider");
            copy_text(out->source, sizeof out->source, "vikingfile");
            copy_text(out->provider, sizeof out->provider, "Vikingfile");
        }
    } else if (!strcmp(host, "akirabox.com") || !strcmp(host, "akirabox.to")) {
        const char *id = p + 1;
        size_t n = strlen(id);
        if ((n == 17 && !strcmp(id + 12, "/file") && is_alnum_span(id, 12)) ||
            (n == 12 && is_alnum_span(id, 12))) {
            if (n == 12 && strlen(out->clean_url) + 6 < sizeof out->clean_url)
                strcat(out->clean_url, "/file");
            copy_text(out->mode, sizeof out->mode, "provider");
            copy_text(out->source, sizeof out->source, "akirabox");
            copy_text(out->provider, sizeof out->provider, "AkiraBox");
        }
    } else if (!strcmp(host, "datanodes.to")) {
        const char *id = p + 1;
        const char *slash = strchr(id, '/');
        size_t id_len = slash ? (size_t)(slash - id) : strlen(id);
        if (id_len == 12 && is_alnum_span(id, 12)) {
            if (slash && slash[1]) {
                char decoded[256];
                if (provider_percent_decode(slash + 1, strlen(slash + 1), decoded, sizeof decoded))
                    clean_custom_filename(decoded, out->inferred_name, sizeof out->inferred_name);
            }
            snprintf(out->clean_url, sizeof out->clean_url, "https://datanodes.to/%.12s", id);
            copy_text(out->mode, sizeof out->mode, "provider");
            copy_text(out->source, sizeof out->source, "datanodes");
            copy_text(out->provider, sizeof out->provider, "DataNodes");
        }
    } else if (host_is_or_under(host, "1fichier.com")) {
        if (query && strlen(query) >= 20 && is_alnum_span(query, 20) && (!query[20] || query[20] == '&')) {
            snprintf(out->clean_url, sizeof out->clean_url, "https://1fichier.com/?%.20s", query);
            copy_text(out->mode, sizeof out->mode, "provider");
            copy_text(out->source, sizeof out->source, "1fichier");
            copy_text(out->provider, sizeof out->provider, "1fichier");
        }
    } else if ((!strcmp(host, "archive.org") && !strncmp(p, "/download/", 10)) ||
               ((host_is_or_under(host, "us.archive.org") || host_is_or_under(host, "ca.archive.org")) &&
                strstr(p, "/items/"))) {
        link_filename(NULL, out->clean_url, out->clean_url, out->inferred_name, sizeof out->inferred_name);
        copy_text(out->mode, sizeof out->mode, "direct");
        copy_text(out->source, sizeof out->source, "custom");
        copy_text(out->provider, sizeof out->provider, "Archive.org");
    } else if (!is_known_landing_host(host) &&
               (!access_type || strcmp(access_type, "HosterLanding") != 0)) {
        if (link_url_allowed(out->clean_url)) {
            copy_text(out->mode, sizeof out->mode, "direct");
            copy_text(out->source, sizeof out->source, "custom");
            copy_text(out->provider, sizeof out->provider,
                      *source_name ? source_name : out->hoster);
        }
    }

    curl_free(host);
    curl_free(path);
    curl_free(query);
    curl_url_cleanup(cu);
}

/* ---- Release cache (locked by cs.mutex; Release returned is safe within Orbit call) ---- */

static void cache_release_locked(const Release *r) {
    if (!r || !r->id[0]) return;
    size_t oldest = 0;
    for (size_t i = 0; i < CUSTOM_RELEASE_CACHE; i++) {
        if (!strcmp(cs.cache[i].release_id, r->id)) {
            cs.cache[i].release = *r;
            cs.cache[i].stamp = ++cs.cache_clock;
            return;
        }
        if (!cs.cache[i].release_id[0]) { oldest = i; break; }
        if (cs.cache[i].stamp < cs.cache[oldest].stamp) oldest = i;
    }
    copy_text(cs.cache[oldest].release_id, sizeof cs.cache[oldest].release_id, r->id);
    cs.cache[oldest].release = *r;
    cs.cache[oldest].stamp = ++cs.cache_clock;
}

/* Note: returns pointer into static cs.cache[] slot; stable while orbit.mutex is held for queue/browser calls. */
static Release *cache_find_locked(const char *id) {
    if (!id || !*id) return NULL;
    for (size_t i = 0; i < CUSTOM_RELEASE_CACHE; i++)
        if (!strcmp(cs.cache[i].release_id, id)) {
            cs.cache[i].stamp = ++cs.cache_clock;
            return &cs.cache[i].release;
        }
    return NULL;
}

/* ---- ZIP reading & parsing for .gssource ---- */

static unsigned char *zip_read_entry_fd(int fd, const char *target_path, size_t max_bytes, size_t *out_len) {
    if (fd < 0 || !target_path || !*target_path) return NULL;
    if (lseek(fd, 0, SEEK_SET) < 0) return NULL;
    struct archive *a = archive_read_new();
    if (!a) return NULL;
    archive_read_support_format_zip_seekable(a);
    unsigned char *buf = NULL;
    if (archive_read_open_fd(a, fd, 64 * 1024) == ARCHIVE_OK) {
        const char *norm_target = skip_rel_prefix(target_path);
        struct archive_entry *e = NULL;
        while (archive_read_next_header(a, &e) == ARCHIVE_OK) {
            const char *name = skip_rel_prefix(archive_entry_pathname(e));
            if (archive_entry_filetype(e) == AE_IFDIR || strcmp(name, norm_target) != 0) {
                archive_read_data_skip(a);
                continue;
            }
            la_int64_t declared = archive_entry_size(e);
            if (declared > (la_int64_t)max_bytes) break;
            size_t cap = declared > 0 ? (size_t)declared + 1 : 4096, len = 0;
            buf = malloc(cap);
            if (!buf) break;
            for (;;) {
                if (cap - len < 4096) {
                    if (len >= max_bytes) { free(buf); buf = NULL; break; }
                    size_t ncap = cap * 2;
                    if (ncap > max_bytes + 1) ncap = max_bytes + 1;
                    unsigned char *next = realloc(buf, ncap);
                    if (!next) { free(buf); buf = NULL; break; }
                    buf = next; cap = ncap;
                }
                la_ssize_t r = archive_read_data(a, buf + len, cap - len - 1);
                if (r < 0) { free(buf); buf = NULL; break; }
                if (r == 0) { buf[len] = 0; if (out_len) *out_len = len; break; }
                len += (size_t)r;
            }
            break;
        }
    }
    archive_read_free(a);
    return buf;
}

static bool name_in_list(const char *path, char list[][128], size_t count) {
    const char *norm = skip_rel_prefix(path);
    for (size_t i = 0; i < count; i++)
        if (!strcmp(norm, skip_rel_prefix(list[i]))) return true;
    return false;
}

/* Normalizes a custom source icon URL: trims stray whitespace (seen on hundreds
 * of .gssource entries) and upgrades PlayStation's gs2-sec icon host to HTTPS. */
static char *clean_icon_dup(const char *raw) {
    if (!raw) return NULL;
    while (*raw && isspace((unsigned char)*raw)) raw++;
    size_t n = strlen(raw);
    while (n && isspace((unsigned char)raw[n - 1])) n--;
    if (!n || n >= 2000) return NULL;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c <= 32 || c >= 127 || c == '"' || c == '<' || c == '>') return NULL;
    }
    char buf[2048];
    if (!strncmp(raw, "http://gs2-sec.ww.prod.dl.playstation.net/", 42)) {
        if (n + 1 >= sizeof buf) return NULL;
        memcpy(buf, "https://", 8);
        memcpy(buf + 8, raw + 7, n - 7);
        buf[n + 1] = 0;
        return xstrdup(buf);
    }
    if (!strncmp(raw, "https://", 8)
#ifdef ORBIT_TEST
        || !strncmp(raw, "http://127.0.0.1:", 17)
#endif
    ) {
        memcpy(buf, raw, n);
        buf[n] = 0;
        return xstrdup(buf);
    }
    return NULL;
}

static bool is_valid_cusa_tid(const char *tid) {
    if (!tid || strlen(tid) != 9 || strncmp(tid, "CUSA", 4)) return false;
    for (size_t i = 4; i < 9; i++)
        if (!isdigit((unsigned char)tid[i])) return false;
    return true;
}

static void parse_gssource_title_array(const cJSON *titles, const CustomSourceMeta *meta,
                                       TitleVec *vec, int *total_releases, uint32_t *dup_seq) {
    const cJSON *item;
    cJSON_ArrayForEach(item, titles) {
        if (!cJSON_IsObject(item)) continue;
        static const char *const name_keys[] = {"name", "title"};
        static const char *const tid_keys[] = {"titleId", "title_id"};
        static const char *const icon_keys[] = {"icon", "iconUrl", "cover", "image"};
        static const char *const pkg_file_keys[] = {"packagesFile", "packages_file"};
        static const char *const size_keys[] = {"sizeBytes", "size_bytes", "size"};
        const char *name = json_str_any(item, name_keys, 2);
        const char *tid = json_str_any(item, tid_keys, 2);
        const char *raw_title_key = *tid ? tid : name;
        if (!*name && !*raw_title_key) continue;

        CustomTitle t = {0};
        char clean_tid[16] = "";
        extract_cusa_or_tid(*tid ? tid : name, clean_tid);
        if (clean_tid[0]) copy_text(t.title_id, sizeof t.title_id, clean_tid);
        else copy_text(t.title_id, sizeof t.title_id, tid);
        normalize_region(json_text(item, "region"), t.region);
        copy_text(t.version, sizeof t.version, json_text(item, "version"));
        const cJSON *rc = cJSON_GetObjectItemCaseSensitive(item, "releaseCount");
        int rel_cnt = cJSON_IsNumber(rc) ? (int)rc->valueint : 0;
        if (rel_cnt < 0) rel_cnt = 0;
        if (rel_cnt > 65535) rel_cnt = 65535;
        t.release_count = (uint16_t)rel_cnt;
        *total_releases += rel_cnt;
        const cJSON *kinds = cJSON_GetObjectItemCaseSensitive(item, "kinds"), *k;
        cJSON_ArrayForEach(k, kinds) if (cJSON_IsString(k)) t.kind_mask |= kind_bit(k->valuestring);
        if (!t.kind_mask) t.kind_mask = 16;
        t.size_bytes = json_i64_any(item, size_keys, 3);

        t.title = xstrdup(*name ? name : raw_title_key);
        t.icon = clean_icon_dup(json_str_any(item, icon_keys, 4));
        t.packages_file = xstrdup(json_str_any(item, pkg_file_keys, 2));
        t.raw_key = xstrdup(raw_title_key);

        char mat[512], hash[17];
        snprintf(mat, sizeof mat, "%s\n%s\n%s\n%u", meta->id, raw_title_key, t.region, ++(*dup_seq));
        short_hash(mat, hash);
        snprintf(t.key, sizeof t.key, "cs-%s", hash);
        if (!title_vec_push(vec, &t)) { title_free(&t); break; }
    }
}

static int parse_gssource_fd(int zip_fd, const unsigned char *raw, size_t size,
                             CustomSourceMeta *meta, TitleVec *vec, char *err, size_t cap) {
    (void)raw; (void)size;
    size_t sj_len = 0;
    unsigned char *sj = zip_read_entry_fd(zip_fd, "source.json", 1024 * 1024, &sj_len);
    if (!sj) {
        copy_text(err, cap, "The .gssource file is missing source.json.");
        return -1;
    }
    cJSON *sjson = cJSON_ParseWithLength((const char *)sj, sj_len);
    free(sj);
    if (!cJSON_IsObject(sjson)) {
        cJSON_Delete(sjson);
        copy_text(err, cap, "source.json inside the .gssource file is unreadable.");
        return -1;
    }
    const cJSON *engine = cJSON_GetObjectItemCaseSensitive(sjson, "engine");
    const cJSON *publisher = cJSON_GetObjectItemCaseSensitive(sjson, "publisher");
    const char *raw_id = json_text(sjson, "id");
    if (!meta->id[0]) sanitize_slug(*raw_id ? raw_id : json_text(sjson, "name"), meta->id, sizeof meta->id);
    const char *sname = json_text(sjson, "name");
    if (*sname) copy_text(meta->name, sizeof meta->name, sname);
    else if (!meta->name[0]) copy_text(meta->name, sizeof meta->name, meta->id);
    copy_text(meta->version, sizeof meta->version, json_text(sjson, "version"));
    copy_text(meta->description, sizeof meta->description, json_text(sjson, "description"));
    copy_text(meta->publisher, sizeof meta->publisher, json_text(publisher, "name"));
    if (!meta->url[0]) {
        static const char *const upd_keys[] = {
            "updateUrl", "update_url", "sourceUrl", "source_url", "downloadUrl", "download_url"
        };
        const char *emb_url = json_str_any(sjson, upd_keys, 6);
        if (!*emb_url && cJSON_IsObject(publisher))
            emb_url = json_str_any(publisher, upd_keys, 6);
        if (*emb_url) {
            char norm_url[2048] = "";
            normalize_url_text(emb_url, norm_url, sizeof norm_url);
            if (custom_source_url_allowed(norm_url))
                copy_text(meta->url, sizeof meta->url, norm_url);
        }
    }
    if (!meta->url[0] && !meta->url_cleared) {
        char def_url[2048] = "";
        if (known_default_update_url(meta->id, def_url, sizeof def_url) && custom_source_url_allowed(def_url))
            copy_text(meta->url, sizeof meta->url, def_url);
    }
    char cat_entry[128] = "catalog.json";
    if (*json_text(engine, "entry"))
        copy_text(cat_entry, sizeof cat_entry, skip_rel_prefix(json_text(engine, "entry")));
    cJSON_Delete(sjson);

    size_t cat_len = 0;
    unsigned char *cat_buf = zip_read_entry_fd(zip_fd, cat_entry, 4 * 1024 * 1024, &cat_len);
    if (!cat_buf) {
        copy_text(err, cap, "The .gssource catalog could not be opened.");
        return -1;
    }
    cJSON *cat = cJSON_ParseWithLength((const char *)cat_buf, cat_len);
    free(cat_buf);
    if (!cJSON_IsObject(cat)) {
        cJSON_Delete(cat);
        copy_text(err, cap, "The .gssource catalog is unreadable.");
        return -1;
    }

    char index_files[CUSTOM_MAX_INDEX_FILES][128];
    size_t index_count = 0;
    const cJSON *ifiles = cJSON_GetObjectItemCaseSensitive(cat, "indexFiles"), *it;
    cJSON_ArrayForEach(it, ifiles) {
        if (index_count < CUSTOM_MAX_INDEX_FILES && cJSON_IsString(it) && *it->valuestring)
            copy_text(index_files[index_count++], 128, skip_rel_prefix(it->valuestring));
    }

    int total_releases = 0;
    uint32_t dup_seq = 0;
    const cJSON *inline_titles = cJSON_GetObjectItemCaseSensitive(cat, "titles");
    if (cJSON_IsArray(inline_titles))
        parse_gssource_title_array(inline_titles, meta, vec, &total_releases, &dup_seq);
    cJSON_Delete(cat);

    if (index_count > 0) {
        if (lseek(zip_fd, 0, SEEK_SET) < 0) {
            copy_text(err, cap, "Could not rewind .gssource archive.");
            return -1;
        }
        struct archive *a = archive_read_new();
        if (!a) { copy_text(err, cap, "Out of memory."); return -1; }
        archive_read_support_format_zip_seekable(a);
        if (archive_read_open_fd(a, zip_fd, 64 * 1024) == ARCHIVE_OK) {
            struct archive_entry *e = NULL;
            while (archive_read_next_header(a, &e) == ARCHIVE_OK) {
                const char *ename = archive_entry_pathname(e);
                if (archive_entry_filetype(e) == AE_IFDIR || !name_in_list(ename, index_files, index_count)) {
                    archive_read_data_skip(a);
                    continue;
                }
                size_t cap_buf = 64 * 1024, len = 0;
                la_int64_t decl = archive_entry_size(e);
                if (decl > (la_int64_t)CUSTOM_SOURCE_SHARD_MAX) { archive_read_data_skip(a); continue; }
                if (decl > 0) cap_buf = (size_t)decl + 1;
                unsigned char *ebuf = malloc(cap_buf);
                if (!ebuf) break;
                for (;;) {
                    if (cap_buf - len < 4096) {
                        if (len >= CUSTOM_SOURCE_SHARD_MAX) { free(ebuf); ebuf = NULL; break; }
                        size_t ncap = cap_buf * 2;
                        unsigned char *next = realloc(ebuf, ncap);
                        if (!next) { free(ebuf); ebuf = NULL; break; }
                        ebuf = next; cap_buf = ncap;
                    }
                    la_ssize_t r = archive_read_data(a, ebuf + len, cap_buf - len - 1);
                    if (r < 0) { free(ebuf); ebuf = NULL; break; }
                    if (r == 0) { ebuf[len] = 0; break; }
                    len += (size_t)r;
                }
                if (ebuf) {
                    cJSON *idx_json = cJSON_ParseWithLength((const char *)ebuf, len);
                    free(ebuf);
                    if (idx_json) {
                        const cJSON *tarr = cJSON_GetObjectItemCaseSensitive(idx_json, "titles");
                        if (cJSON_IsArray(tarr))
                            parse_gssource_title_array(tarr, meta, vec, &total_releases, &dup_seq);
                        cJSON_Delete(idx_json);
                    }
                }
            }
        }
        archive_read_free(a);
    }

    copy_text(meta->kind, sizeof meta->kind, "gssource");
    meta->title_count = (int)vec->count;
    meta->release_count = total_releases > 0 ? total_releases : (int)vec->count;
    if (!meta->version[0]) copy_text(meta->version, sizeof meta->version, "1.0");
    return 0;
}

/* ---- Plain JSON parser ---- */

static void canonical_json_group_key(const cJSON *item, char *out, size_t cap) {
    static const char *const tid_keys[] = {"titleId", "title_id"};
    static const char *const name_keys[] = {"name", "title"};
    const char *tid = json_str_any(item, tid_keys, 2);
    char extracted[16] = "";
    extract_cusa_or_tid(tid, extracted);
    if (extracted[0]) { copy_text(out, cap, extracted); return; }
    if (*tid) { copy_text(out, cap, tid); return; }
    const char *name = json_str_any(item, name_keys, 2);
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)name; *p && n + 1 < cap; p++)
        out[n++] = (char)tolower(*p);
    out[n] = 0;
}

static const cJSON *find_json_items_array(const cJSON *root, bool *single_object) {
    *single_object = false;
    if (cJSON_IsArray(root)) return root;
    if (!cJSON_IsObject(root)) return NULL;
    static const char *const arr_keys[] = {"items", "games", "packages", "releases", "titles"};
    for (size_t i = 0; i < sizeof arr_keys / sizeof arr_keys[0]; i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, arr_keys[i]);
        if (cJSON_IsArray(v)) return v;
    }
    static const char *const url_keys[] = {"url", "pkgUrl", "pkg_url", "pkg", "downloadUrl", "download_url", "link"};
    if (*json_str_any(root, url_keys, 7)) {
        *single_object = true;
        return root;
    }
    return NULL;
}

static int parse_json_bytes(const unsigned char *data, size_t size, const char *name_hint,
                            CustomSourceMeta *meta, TitleVec *vec, char *err, size_t cap) {
    cJSON *root = cJSON_ParseWithLength((const char *)data, size);
    if (!root) {
        copy_text(err, cap, "The custom source JSON could not be parsed.");
        return -1;
    }
    bool single_obj = false;
    const cJSON *arr = find_json_items_array(root, &single_obj);
    if (!arr) {
        cJSON_Delete(root);
        copy_text(err, cap, "Expected a JSON list of games or packages.");
        return -1;
    }
    char manifest_ver[64] = "";
    if (cJSON_IsObject(root) && !single_obj) {
        const char *mid = json_text(root, "id");
        const char *mname = json_text(root, "name");
        const char *mver = json_text(root, "version");
        const char *mdesc = json_text(root, "description");
        const char *mpub = json_text(root, "publisher");
        if (*mid && !meta->id[0]) sanitize_slug(mid, meta->id, sizeof meta->id);
        if (*mname) copy_text(meta->name, sizeof meta->name, mname);
        if (*mver) copy_text(manifest_ver, sizeof manifest_ver, mver);
        if (*mdesc) copy_text(meta->description, sizeof meta->description, mdesc);
        if (*mpub) copy_text(meta->publisher, sizeof meta->publisher, mpub);
        if (!meta->url[0]) {
            static const char *const upd_keys[] = {
                "updateUrl", "update_url", "sourceUrl", "source_url", "downloadUrl", "download_url"
            };
            const char *emb_url = json_str_any(root, upd_keys, 6);
            if (*emb_url) {
                char norm_url[2048] = "";
                normalize_url_text(emb_url, norm_url, sizeof norm_url);
                if (custom_source_url_allowed(norm_url))
                    copy_text(meta->url, sizeof meta->url, norm_url);
            }
        }
    }
    if (!meta->name[0]) copy_text(meta->name, sizeof meta->name, *name_hint ? name_hint : "Custom JSON source");
    if (!meta->id[0]) sanitize_slug(meta->name, meta->id, sizeof meta->id);

    static const char *const name_keys[] = {"name", "title"};
    static const char *const url_keys[] = {"url", "pkgUrl", "pkg_url", "pkg", "downloadUrl", "download_url", "link", "fileUrl"};
    static const char *const icon_keys[] = {"icon", "iconUrl", "icon_url", "cover", "coverUrl", "image"};
    static const char *const ver_keys[] = {"version", "ver", "appVersion", "updateVersion"};
    static const char *const sha_keys[] = {"sha256", "sha_256", "hash", "checksum"};
    static const char *const size_keys[] = {"sizeBytes", "size_bytes", "size"};
    static const char *const kind_keys[] = {"kind", "type", "category"};

    StrBuf ver_digest = {0};
    int count = single_obj ? 1 : cJSON_GetArraySize(arr);
    int rel_total = 0;
    char single_ver[64] = "";

    for (int i = 0; i < count; i++) {
        const cJSON *item = single_obj ? arr : cJSON_GetArrayItem(arr, i);
        if (!cJSON_IsObject(item)) continue;
        const char *url = json_str_any(item, url_keys, 8);
        const cJSON *sub_pkgs = cJSON_GetObjectItemCaseSensitive(item, "packages");
        if (!cJSON_IsArray(sub_pkgs)) sub_pkgs = cJSON_GetObjectItemCaseSensitive(item, "releases");
        if (!*url && !cJSON_IsArray(sub_pkgs)) continue;

        const char *iname = json_str_any(item, name_keys, 2);
        const char *iver = json_str_any(item, ver_keys, 4);
        const char *isha = json_str_any(item, sha_keys, 4);
        if (count == 1) copy_text(single_ver, sizeof single_ver, iver);

        sb_str(&ver_digest, iname); sb_append(&ver_digest, "\x1f", 1);
        sb_str(&ver_digest, iver); sb_append(&ver_digest, "\x1f", 1);
        sb_str(&ver_digest, url); sb_append(&ver_digest, "\x1f", 1);
        sb_str(&ver_digest, isha); sb_append(&ver_digest, "\n", 1);

        char gkey[256] = "";
        canonical_json_group_key(item, gkey, sizeof gkey);
        if (!gkey[0]) continue;

        int pkg_in_item = cJSON_IsArray(sub_pkgs) ? cJSON_GetArraySize(sub_pkgs) : 1;
        rel_total += pkg_in_item;

        CustomTitle *existing = NULL;
        for (size_t k = 0; k < vec->count; k++) {
            if (vec->items[k].raw_key && !strcmp(vec->items[k].raw_key, gkey)) {
                existing = &vec->items[k];
                break;
            }
        }
        if (existing) {
            if (existing->release_count + pkg_in_item < 65535)
                existing->release_count = (uint16_t)(existing->release_count + pkg_in_item);
            existing->kind_mask |= kind_bit(json_str_any(item, kind_keys, 3));
            if (*iver && (!existing->version[0] || strcmp(iver, existing->version) > 0))
                copy_text(existing->version, sizeof existing->version, iver);
            if (!existing->icon) {
                existing->icon = clean_icon_dup(json_str_any(item, icon_keys, 6));
            }
            continue;
        }

        CustomTitle t = {0};
        extract_cusa_or_tid(gkey, t.title_id);
        normalize_region(json_text(item, "region"), t.region);
        copy_text(t.version, sizeof t.version, iver);
        t.release_count = (uint16_t)(pkg_in_item > 0 ? pkg_in_item : 1);
        t.kind_mask = kind_bit(json_str_any(item, kind_keys, 3));
        t.size_bytes = json_i64_any(item, size_keys, 3);
        const char *title_txt = *iname ? iname : (*url ? url : gkey);
        if (!*iname && *url) {
            char tmp_name[160];
            link_filename(NULL, url, url, tmp_name, sizeof tmp_name);
            t.title = xstrdup(*tmp_name ? tmp_name : title_txt);
        } else {
            t.title = xstrdup(title_txt);
        }
        t.icon = clean_icon_dup(json_str_any(item, icon_keys, 6));
        t.raw_key = xstrdup(gkey);

        char mat[512], hash[17];
        snprintf(mat, sizeof mat, "%s\n%s", meta->id, gkey);
        short_hash(mat, hash);
        snprintf(t.key, sizeof t.key, "cs-%s", hash);
        if (!title_vec_push(vec, &t)) { title_free(&t); break; }
    }

    if (manifest_ver[0]) copy_text(meta->version, sizeof meta->version, manifest_ver);
    else if (count == 1 && single_ver[0]) copy_text(meta->version, sizeof meta->version, single_ver);
    else if (ver_digest.len) {
        char h[65];
        sha256_bytes(ver_digest.data, ver_digest.len, h);
        snprintf(meta->version, sizeof meta->version, "rev-%.10s", h);
    } else copy_text(meta->version, sizeof meta->version, "1.0");

    free(ver_digest.data);
    cJSON_Delete(root);

    if (!vec->count) {
        copy_text(err, cap, "The custom JSON list did not contain any downloadable items.");
        return -1;
    }
    copy_text(meta->kind, sizeof meta->kind, "json");
    meta->title_count = (int)vec->count;
    meta->release_count = rel_total;
    return 0;
}

/* ---- Index persistence (<file_key>.idx) & Manifest persistence (manifest.json) ---- */

static int write_index_cache_fd(int dir_fd, const CustomSourceMeta *meta, const TitleVec *vec) {
    StrBuf sb = {0};
    sb_str(&sb, "{\"titles\":[");
    for (size_t i = 0; i < vec->count; i++) {
        const CustomTitle *t = &vec->items[i];
        if (i) sb_append(&sb, ",", 1);
        sb_str(&sb, "{\"key\":"); sb_json_str(&sb, t->key);
        sb_str(&sb, ",\"title\":"); sb_json_str(&sb, t->title ? t->title : "");
        if (t->title_id[0]) { sb_str(&sb, ",\"titleId\":"); sb_json_str(&sb, t->title_id); }
        if (t->region[0]) { sb_str(&sb, ",\"region\":"); sb_json_str(&sb, t->region); }
        if (t->version[0]) { sb_str(&sb, ",\"version\":"); sb_json_str(&sb, t->version); }
        if (t->icon) { sb_str(&sb, ",\"icon\":"); sb_json_str(&sb, t->icon); }
        if (t->packages_file) { sb_str(&sb, ",\"packagesFile\":"); sb_json_str(&sb, t->packages_file); }
        if (t->raw_key) { sb_str(&sb, ",\"rawKey\":"); sb_json_str(&sb, t->raw_key); }
        char tail[128];
        snprintf(tail, sizeof tail, ",\"releaseCount\":%u,\"kindMask\":%u,\"sizeBytes\":%lld}",
                 t->release_count, t->kind_mask, (long long)t->size_bytes);
        sb_str(&sb, tail);
    }
    sb_str(&sb, "]}");
    char idx_name[64];
    snprintf(idx_name, sizeof idx_name, "%s.idx", meta->file_key);
    int rc = sb.data ? write_atomic_at(dir_fd, idx_name, sb.data, sb.len) : -1;
    free(sb.data);
    return rc;
}

static int load_index_cache(int dir_fd, size_t source_idx, const CustomSourceMeta *meta, TitleVec *vec) {
    char idx_name[64];
    snprintf(idx_name, sizeof idx_name, "%s.idx", meta->file_key);
    int fd = openat(dir_fd, idx_name, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;
    size_t len = 0;
    unsigned char *raw = read_fd_bounded(fd, CUSTOM_SOURCE_SHARD_MAX * 2, &len);
    close(fd);
    if (!raw) return -1;
    cJSON *o = cJSON_ParseWithLength((const char *)raw, len);
    free(raw);
    const cJSON *arr = cJSON_GetObjectItemCaseSensitive(o, "titles"), *item;
    if (!cJSON_IsArray(arr)) { cJSON_Delete(o); return -1; }
    cJSON_ArrayForEach(item, arr) {
        if (!cJSON_IsObject(item)) continue;
        CustomTitle t = {0};
        t.source_idx = source_idx;
        copy_text(t.key, sizeof t.key, json_text(item, "key"));
        copy_text(t.title_id, sizeof t.title_id, json_text(item, "titleId"));
        copy_text(t.region, sizeof t.region, json_text(item, "region"));
        copy_text(t.version, sizeof t.version, json_text(item, "version"));
        t.release_count = (uint16_t)json_int(item, "releaseCount");
        t.kind_mask = (uint8_t)json_int(item, "kindMask");
        t.size_bytes = json_int(item, "sizeBytes");
        t.title = xstrdup(json_text(item, "title"));
        t.icon = clean_icon_dup(json_text(item, "icon"));
        t.packages_file = xstrdup(json_text(item, "packagesFile"));
        t.raw_key = xstrdup(json_text(item, "rawKey"));
        if (!t.key[0] || !t.title || !title_vec_push(vec, &t)) {
            title_free(&t);
        }
    }
    cJSON_Delete(o);
    return 0;
}

static int manifest_save_locked(void) {
    if (ensure_cs_dir_locked()) return -1;
    cJSON *root = cJSON_CreateObject();
    cJSON *arr = cJSON_AddArrayToObject(root, "sources");
    for (size_t i = 0; i < cs.source_count; i++) {
        const CustomSourceMeta *m = &cs.sources[i];
        cJSON *s = cJSON_CreateObject();
        cJSON_AddStringToObject(s, "id", m->id);
        cJSON_AddStringToObject(s, "fileKey", m->file_key);
        cJSON_AddStringToObject(s, "name", m->name);
        cJSON_AddStringToObject(s, "version", m->version);
        cJSON_AddStringToObject(s, "previousVersion", m->previous_version);
        cJSON_AddStringToObject(s, "description", m->description);
        cJSON_AddStringToObject(s, "publisher", m->publisher);
        cJSON_AddStringToObject(s, "url", m->url);
        cJSON_AddStringToObject(s, "origin", m->origin);
        cJSON_AddStringToObject(s, "kind", m->kind);
        cJSON_AddStringToObject(s, "etag", m->etag);
        cJSON_AddStringToObject(s, "modified", m->modified);
        cJSON_AddStringToObject(s, "fileHash", m->file_hash);
        cJSON_AddStringToObject(s, "error", m->error);
        cJSON_AddBoolToObject(s, "enabled", m->enabled);
        cJSON_AddBoolToObject(s, "updatedRecently", m->updated_recently);
        if (m->url_cleared) cJSON_AddBoolToObject(s, "urlCleared", true);
        cJSON_AddNumberToObject(s, "addedAt", (double)m->added_at);
        cJSON_AddNumberToObject(s, "updatedAt", (double)m->updated_at);
        cJSON_AddNumberToObject(s, "checkedAt", (double)m->checked_at);
        cJSON_AddNumberToObject(s, "titleCount", m->title_count);
        cJSON_AddNumberToObject(s, "releaseCount", m->release_count);
        cJSON_AddItemToArray(arr, s);
    }
    char *printed = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!printed) return -1;
    int rc = write_atomic_at(cs.dir_fd, "manifest.json", printed, strlen(printed));
    free(printed);
    return rc;
}

static void rebuild_enabled_titles_locked(void) {
    for (size_t i = 0; i < cs.title_count; i++) title_free(&cs.titles[i]);
    free(cs.titles);
    cs.titles = NULL;
    cs.title_count = 0;
    if (ensure_cs_dir_locked()) return;
    TitleVec vec = {0};
    for (size_t i = 0; i < cs.source_count; i++) {
        if (!cs.sources[i].enabled) continue;
        load_index_cache(cs.dir_fd, i, &cs.sources[i], &vec);
    }
    for (size_t i = 0; i < vec.count; i++)
        compute_group_key(&vec.items[i]);
    cs.titles = vec.items;
    cs.title_count = vec.count;
    cs.revision++;
}

static void sync_orbit_revision(unsigned rev) {
    pthread_mutex_lock(&orbit.mutex);
    orbit.custom_sources_revision = rev;
    pthread_cond_broadcast(&orbit.changed);
    pthread_mutex_unlock(&orbit.mutex);
}

/* ---- Pause jobs if custom source disabled/removed ---- */

static void pause_disabled_custom_jobs(void) {
    pthread_mutex_lock(&orbit.mutex);
    bool changed = false;
    for (size_t i = 0; i < orbit.job_count; i++) {
        Job *j = &orbit.jobs[i];
        if (!j->id[0] || !custom_sources_is_id(j->release_id)) continue;
        if (source_enabled_locked(&j->release)) continue;
        bool active = job_active(j);
        if (active || !strcmp(j->status, "queued") || !strcmp(j->status, "retrying")) {
            if (!active) {
                j->pause = true;
                copy_text(j->status, sizeof j->status, "paused");
            } else {
                j->pause = true;
            }
            copy_text(j->error, sizeof j->error, "Custom source disabled. Enable it in Sources before resuming.");
            changed = true;
        }
    }
    if (changed) state_save_locked();
    pthread_cond_broadcast(&orbit.changed);
    pthread_mutex_unlock(&orbit.mutex);
}

/* ---- Ingest binary buffer as new source or source update ---- */

static int parse_and_store_payload(const unsigned char *data, size_t size, const char *name_hint,
                                   const char *origin, const char *url, const char *etag, const char *modified,
                                   CustomSourceMeta *existing, bool *version_changed, char *old_version_out,
                                   char *err, size_t cap) {
    if (!data || !size || size > CUSTOM_SOURCE_MAX_BYTES) {
        copy_text(err, cap, "Custom source file is empty or exceeds the 16 MiB limit.");
        return 400;
    }
    char hash[65] = "";
    sha256_bytes(data, size, hash);

    pthread_mutex_lock(&cs.mutex);
    if (ensure_cs_dir_locked()) {
        pthread_mutex_unlock(&cs.mutex);
        copy_text(err, cap, "Cannot access Orbit state storage.");
        return 503;
    }
    int dir_fd = dup(cs.dir_fd);
    pthread_mutex_unlock(&cs.mutex);
    if (dir_fd < 0) {
        copy_text(err, cap, "Out of file descriptors.");
        return 503;
    }

    CustomSourceMeta next = {0};
    if (existing) {
        next = *existing;
        next.error[0] = 0;
    } else {
        next.enabled = true;
        next.added_at = time(NULL);
        copy_text(next.origin, sizeof next.origin, origin);
        if (url) copy_text(next.url, sizeof next.url, url);
        if (name_hint && *name_hint) copy_text(next.name, sizeof next.name, name_hint);
        char fk_hash[17];
        short_hash(url && *url ? url : hash, fk_hash);
        snprintf(next.file_key, sizeof next.file_key, "src-%s", fk_hash);
    }

    char tmp_bin[64];
    snprintf(tmp_bin, sizeof tmp_bin, "%s.parse.tmp", next.file_key);
    int rc = 400;
    TitleVec vec = {0};
    bool is_zip = is_zip_magic(data, size);

    if (is_zip) {
        int fd = openat(dir_fd, tmp_bin, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (fd < 0) {
            copy_text(err, cap, "Could not stage .gssource archive.");
            close(dir_fd);
            return 503;
        }
        size_t wpos = 0;
        bool write_ok = true;
        while (wpos < size) {
            ssize_t w = write(fd, data + wpos, size - wpos);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { write_ok = false; break; }
            wpos += (size_t)w;
        }
        if (write_ok && parse_gssource_fd(fd, data, size, &next, &vec, err, cap) == 0)
            rc = 0;
        else if (!write_ok)
            copy_text(err, cap, "Could not write .gssource archive.");
        close(fd);
    } else {
        if (parse_json_bytes(data, size, name_hint, &next, &vec, err, cap) == 0)
            rc = 0;
    }

    if (rc) {
        unlinkat(dir_fd, tmp_bin, 0);
        title_vec_free(&vec);
        close(dir_fd);
        return 400;
    }

    char bin_name[64];
    snprintf(bin_name, sizeof bin_name, "%s.bin", next.file_key);
    int persist_rc = 0;
    if (is_zip) {
        if (renameat(dir_fd, tmp_bin, dir_fd, bin_name)) persist_rc = -1;
    } else {
        persist_rc = write_atomic_at(dir_fd, bin_name, data, size);
    }
    if (!persist_rc) persist_rc = write_index_cache_fd(dir_fd, &next, &vec);
    title_vec_free(&vec);
    close(dir_fd);

    if (persist_rc) {
        copy_text(err, cap, "Could not save custom source to console storage.");
        return 503;
    }

    time_t now = time(NULL);
    copy_text(next.file_hash, sizeof next.file_hash, hash);
    if (etag && *etag) copy_text(next.etag, sizeof next.etag, etag);
    if (modified && *modified) copy_text(next.modified, sizeof next.modified, modified);
    next.checked_at = now;
    if (!next.added_at) next.added_at = now;
    if (version_changed) *version_changed = false;
    if (old_version_out) old_version_out[0] = 0;

    pthread_mutex_lock(&cs.mutex);
    ssize_t idx = -1;
    if (existing) {
        for (size_t i = 0; i < cs.source_count; i++)
            if (!strcmp(cs.sources[i].id, existing->id)) { idx = (ssize_t)i; break; }
    } else {
        /* If re-adding same URL or ID, update existing slot in-place cleanly. */
        for (size_t i = 0; i < cs.source_count; i++)
            if (!strcmp(cs.sources[i].id, next.id) ||
                (next.url[0] && !strcmp(cs.sources[i].url, next.url))) {
                idx = (ssize_t)i;
                break;
            }
    }

    if (idx < 0 && cs.source_count >= CUSTOM_SOURCES_MAX) {
        pthread_mutex_unlock(&cs.mutex);
        copy_text(err, cap, "Maximum number of custom sources reached (32). Remove one first.");
        return 409;
    }

    if (idx >= 0) {
        CustomSourceMeta *cur = &cs.sources[idx];
        bool ver_diff = cur->version[0] && next.version[0] && strcmp(cur->version, next.version) != 0;
        if (ver_diff) {
            if (old_version_out) copy_text(old_version_out, 64, cur->version);
            if (version_changed) *version_changed = true;
            copy_text(next.previous_version, sizeof next.previous_version, cur->version);
            next.updated_recently = true;
            next.updated_at = now;
        } else {
            copy_text(next.previous_version, sizeof next.previous_version, cur->previous_version);
            next.updated_recently = cur->updated_recently;
            next.updated_at = cur->updated_at ? cur->updated_at : now;
        }
        if (strcmp(cur->file_key, next.file_key)) {
            char old_bin[64], old_idx[64];
            snprintf(old_bin, sizeof old_bin, "%s.bin", cur->file_key);
            snprintf(old_idx, sizeof old_idx, "%s.idx", cur->file_key);
            unlinkat(cs.dir_fd, old_bin, 0);
            unlinkat(cs.dir_fd, old_idx, 0);
        }
        next.enabled = cur->enabled;
        if (!next.url[0] && cur->url[0])
            copy_text(next.url, sizeof next.url, cur->url);
        next.url_cleared = next.url[0] ? false : cur->url_cleared;
        *cur = next;
    } else {
        next.updated_at = now;
        cs.sources[cs.source_count++] = next;
    }
    int mrc = manifest_save_locked();
    rebuild_enabled_titles_locked();
    unsigned rev = cs.revision;
    pthread_mutex_unlock(&cs.mutex);

    if (mrc) {
        copy_text(err, cap, "Could not save custom sources list.");
        return 503;
    }
    sync_orbit_revision(rev);
    return 200;
}

/* ---- HTTPS fetch & GitHub Releases resolver for custom source URLs ---- */

static bool strcasestr_ascii(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return false;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++)
        if (!strncasecmp(p, needle, nl)) return true;
    return false;
}

static bool github_seg_ok(const char *s, size_t n) {
    if (!n || n >= 128) return false;
    if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '-' && c != '_' && c != '.') return false;
    }
    return true;
}

/* Recognises GitHub repo/releases URLs:
 *   https://github.com/<owner>/<repo>
 *   https://github.com/<owner>/<repo>/releases
 *   https://github.com/<owner>/<repo>/releases/latest
 * Direct file URLs (/releases/download/..., /releases/latest/download/..., /raw/...)
 * return false so they are fetched directly without touching the GitHub API. */
static bool parse_github_releases_repo(const char *url, char *owner, size_t owner_cap,
                                       char *repo, size_t repo_cap) {
    if (!url || !*url) return false;
    CURLU *cu = curl_url();
    if (!cu) return false;
    char *scheme = NULL, *host = NULL, *path = NULL, *frag = NULL;
    char *user = NULL, *pass = NULL;
    bool ok = !curl_url_set(cu, CURLUPART_URL, url, 0) &&
              !curl_url_get(cu, CURLUPART_SCHEME, &scheme, 0) &&
              !curl_url_get(cu, CURLUPART_HOST, &host, 0) &&
              !curl_url_get(cu, CURLUPART_PATH, &path, 0);
    curl_url_get(cu, CURLUPART_FRAGMENT, &frag, 0);
    curl_url_get(cu, CURLUPART_USER, &user, 0);
    curl_url_get(cu, CURLUPART_PASSWORD, &pass, 0);

    bool matched = false;
    if (ok && scheme && !strcasecmp(scheme, "https") &&
        host && (!strcasecmp(host, "github.com") || !strcasecmp(host, "www.github.com")) &&
        path && path[0] == '/' && !user && !pass && !frag) {
        const char *segs[4] = {0};
        size_t lens[4] = {0};
        int count = 0;
        const char *p = path;
        while (*p == '/') p++;
        while (*p && count < 4) {
            const char *start = p;
            while (*p && *p != '/') p++;
            segs[count] = start;
            lens[count] = (size_t)(p - start);
            count++;
            while (*p == '/') p++;
        }
        if (*p == 0 && count >= 2 && count <= 4 &&
            github_seg_ok(segs[0], lens[0]) && github_seg_ok(segs[1], lens[1])) {
            bool tail_ok = (count == 2) ||
                           (count == 3 && lens[2] == 8 && !strncasecmp(segs[2], "releases", 8)) ||
                           (count == 4 && lens[2] == 8 && !strncasecmp(segs[2], "releases", 8) &&
                            lens[3] == 6 && !strncasecmp(segs[3], "latest", 6));
            if (tail_ok) {
                size_t rlen = lens[1];
                if (rlen > 4 && !strncasecmp(segs[1] + rlen - 4, ".git", 4)) rlen -= 4;
                if (rlen > 0 && lens[0] < owner_cap && rlen < repo_cap) {
                    memcpy(owner, segs[0], lens[0]);
                    owner[lens[0]] = 0;
                    memcpy(repo, segs[1], rlen);
                    repo[rlen] = 0;
                    matched = true;
                }
            }
        }
    }
    curl_free(scheme); curl_free(host); curl_free(path);
    curl_free(frag); curl_free(user); curl_free(pass);
    curl_url_cleanup(cu);
    return matched;
}

static bool custom_source_url_allowed(const char *url) {
    if (link_url_allowed(url)) return true;
#ifdef ORBIT_TEST
    const char *gh = getenv("ORBIT_TEST_GITHUB_API_ORIGIN");
    if (gh && *gh) {
        char owner[128], repo[128];
        if (parse_github_releases_repo(url, owner, sizeof owner, repo, sizeof repo))
            return true;
    }
#endif
    return false;
}

static bool github_asset_url_allowed(const char *url) {
    if (!link_url_allowed(url)) return false;
#ifdef ORBIT_TEST
    return true;
#else
    char host[128] = "";
    link_host(url, host, sizeof host);
    return host_is_or_under(host, "github.com") || host_is_or_under(host, "githubusercontent.com");
#endif
}

typedef struct {
    unsigned char *data;
    size_t size, cap, max_bytes;
    char etag[256];
    char modified[128];
} FetchBuf;

static size_t fetch_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    FetchBuf *fb = userdata;
    size_t limit = fb->max_bytes ? fb->max_bytes : CUSTOM_SOURCE_MAX_BYTES;
    if (size && nmemb > SIZE_MAX / size) return 0;
    size_t n = size * nmemb;
    if (n > limit - fb->size) return 0;
    if (fb->size + n + 1 > fb->cap) {
        size_t ncap = fb->cap ? fb->cap * 2 : 65536;
        while (ncap < fb->size + n + 1) ncap *= 2;
        if (ncap > limit + 1) ncap = limit + 1;
        unsigned char *next = realloc(fb->data, ncap);
        if (!next) return 0;
        fb->data = next;
        fb->cap = ncap;
    }
    memcpy(fb->data + fb->size, ptr, n);
    fb->size += n;
    fb->data[fb->size] = 0;
    return n;
}

static size_t fetch_hdr_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    FetchBuf *fb = userdata;
    size_t n = size * nmemb;
    if (n > 5 && !strncasecmp(ptr, "ETag:", 5)) {
        size_t len = n - 5;
        const char *s = ptr + 5;
        while (len && (*s == ' ' || *s == '\t')) { s++; len--; }
        while (len && (s[len - 1] == '\r' || s[len - 1] == '\n' || s[len - 1] == ' ')) len--;
        if (len < sizeof fb->etag) { memcpy(fb->etag, s, len); fb->etag[len] = 0; }
    } else if (n > 14 && !strncasecmp(ptr, "Last-Modified:", 14)) {
        size_t len = n - 14;
        const char *s = ptr + 14;
        while (len && (*s == ' ' || *s == '\t')) { s++; len--; }
        while (len && (s[len - 1] == '\r' || s[len - 1] == '\n' || s[len - 1] == ' ')) len--;
        if (len < sizeof fb->modified) { memcpy(fb->modified, s, len); fb->modified[len] = 0; }
    }
    return n;
}

static int fetch_progress_cb(void *ctx, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal, curl_off_t ulnow) {
    (void)ctx; (void)dltotal; (void)dlnow; (void)ultotal; (void)ulnow;
    pthread_mutex_lock(&cs.mutex);
    bool stop = cs.stop;
    pthread_mutex_unlock(&cs.mutex);
    return stop ? 1 : 0;
}

static int fetch_url_bytes(const char *url, const char *if_etag, const char *if_mod,
                           const char *accept_hdr, size_t max_bytes,
                           FetchBuf *out, long *http_status, char *err, size_t cap) {
    memset(out, 0, sizeof *out);
    out->max_bytes = max_bytes ? max_bytes : CUSTOM_SOURCE_MAX_BYTES;
    *http_status = 0;
    if (!link_url_allowed(url)) {
        copy_text(err, cap, "Custom source links must start with https://.");
        return -1;
    }
    CURL *c = curl_easy_init();
    if (!c) { copy_text(err, cap, "Could not start HTTPS request."); return -1; }
    struct curl_slist *hdrs = NULL;
    if (accept_hdr && *accept_hdr)
        hdrs = curl_slist_append(hdrs, accept_hdr);
    if (if_etag && *if_etag) {
        char h[320];
        snprintf(h, sizeof h, "If-None-Match: %s", if_etag);
        hdrs = curl_slist_append(hdrs, h);
    }
    if (if_mod && *if_mod) {
        char h[200];
        snprintf(h, sizeof h, "If-Modified-Since: %s", if_mod);
        hdrs = curl_slist_append(hdrs, h);
    }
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
    curl_easy_setopt(c, CURLOPT_OPENSOCKETFUNCTION, provider_open_socket);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(c, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 15L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 60L);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_LIMIT, 1024L);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_TIME, 30L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)out->max_bytes);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "Orbit-Store/" ORBIT_VERSION);
    if (hdrs) curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, fetch_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, fetch_hdr_cb);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, out);
    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, fetch_progress_cb);
    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);

    CURLcode rc = curl_easy_perform(c);
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, http_status);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(c);

    if (rc != CURLE_OK) {
        free(out->data); out->data = NULL;
        snprintf(err, cap, "Could not fetch source (%s).", curl_easy_strerror(rc));
        return -1;
    }
    if (*http_status == 304) return 0;
    if (*http_status != 200 || !out->data || !out->size) {
        free(out->data); out->data = NULL;
        snprintf(err, cap, "Source server returned HTTP %ld.", *http_status);
        return -1;
    }
    return 0;
}

static int fetch_custom_url(const char *url, const char *if_etag, const char *if_mod,
                            FetchBuf *out, long *http_status, char *err, size_t cap) {
    return fetch_url_bytes(url, if_etag, if_mod, NULL, CUSTOM_SOURCE_MAX_BYTES,
                           out, http_status, err, cap);
}

/* Returns: 0 if url is not a GitHub repo/releases URL,
 *          1 if resolved into asset_url (and asset_name),
 *         -1 if GitHub resolution failed (err populated). */
static int resolve_github_release_url(const char *url, const CustomSourceMeta *existing,
                                      char *asset_url, size_t asset_cap,
                                      char *asset_name, size_t name_cap,
                                      char *err, size_t cap) {
    asset_url[0] = 0;
    asset_name[0] = 0;
    char owner[128] = "", repo[128] = "";
    if (!parse_github_releases_repo(url, owner, sizeof owner, repo, sizeof repo))
        return 0;

    char api_url[512];
#ifdef ORBIT_TEST
    const char *gh_origin = getenv("ORBIT_TEST_GITHUB_API_ORIGIN");
    if (gh_origin && *gh_origin)
        snprintf(api_url, sizeof api_url, "%s/repos/%s/%s/releases/latest", gh_origin, owner, repo);
    else
        snprintf(api_url, sizeof api_url, "https://api.github.com/repos/%s/%s/releases/latest", owner, repo);
#else
    snprintf(api_url, sizeof api_url, "https://api.github.com/repos/%s/%s/releases/latest", owner, repo);
#endif

    FetchBuf fb = {0};
    long status = 0;
    if (fetch_url_bytes(api_url, NULL, NULL, "Accept: application/vnd.github+json",
                        256 * 1024, &fb, &status, err, cap)) {
        if (status == 404)
            copy_text(err, cap, "No published GitHub release found for that repository.");
        else if (status == 403 || status == 429)
            copy_text(err, cap, "GitHub API rate limit reached. Try again later or use a direct release link.");
        return -1;
    }

    cJSON *root = cJSON_ParseWithLength((const char *)fb.data, fb.size);
    free(fb.data);
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        copy_text(err, cap, "GitHub release metadata could not be read.");
        return -1;
    }

    const cJSON *assets = cJSON_GetObjectItemCaseSensitive(root, "assets"), *a;
    int best_score = -1;
    char best_url[2048] = "", best_name[128] = "";
    cJSON_ArrayForEach(a, assets) {
        if (!cJSON_IsObject(a)) continue;
        const char *aname = json_text(a, "name");
        const char *dl = json_text(a, "browser_download_url");
        if (!*aname || !*dl) continue;
        bool is_gs = ends_with_nocase(aname, ".gssource");
        bool is_js = ends_with_nocase(aname, ".json");
        if (!is_gs && !is_js) continue;
        if (!github_asset_url_allowed(dl)) continue;

        int score = is_gs ? 100 : 50;
        if (existing) {
            char stem[128] = "";
            copy_text(stem, sizeof stem, aname);
            size_t slen = strlen(stem);
            if (is_gs && slen > 9) stem[slen - 9] = 0;
            else if (is_js && slen > 5) stem[slen - 5] = 0;
            if ((stem[0] && (strcasestr_ascii(existing->id, stem) || strcasestr_ascii(existing->name, stem))) ||
                (existing->id[0] && strcasestr_ascii(aname, existing->id)) ||
                (existing->name[0] && strcasestr_ascii(aname, existing->name)))
                score += 20;
        }
        if (score > best_score) {
            best_score = score;
            copy_text(best_url, sizeof best_url, dl);
            copy_text(best_name, sizeof best_name, aname);
        }
    }
    cJSON_Delete(root);

    if (best_score < 0 || !best_url[0]) {
        copy_text(err, cap, "No .gssource or .json file found in the latest GitHub release.");
        return -1;
    }
    copy_text(asset_url, asset_cap, best_url);
    size_t n = strlen(best_name);
    if (n > 9 && !strcasecmp(best_name + n - 9, ".gssource")) best_name[n - 9] = 0;
    else if (n > 5 && !strcasecmp(best_name + n - 5, ".json")) best_name[n - 5] = 0;
    copy_text(asset_name, name_cap, best_name);
    return 1;
}

static void record_source_error(const char *id, const char *err_msg) {
    pthread_mutex_lock(&cs.mutex);
    for (size_t i = 0; i < cs.source_count; i++) {
        if (!strcmp(cs.sources[i].id, id)) {
            cs.sources[i].checked_at = time(NULL);
            copy_text(cs.sources[i].error, sizeof cs.sources[i].error, err_msg);
            manifest_save_locked();
            break;
        }
    }
    pthread_mutex_unlock(&cs.mutex);
}

static void url_basename_hint(const char *url, char *out, size_t cap) {
    char clean[160] = "";
    link_filename(NULL, url, url, clean, sizeof clean);
    size_t n = strlen(clean);
    if (n > 9 && !strcasecmp(clean + n - 9, ".gssource")) clean[n - 9] = 0;
    else if (n > 5 && !strcasecmp(clean + n - 5, ".json")) clean[n - 5] = 0;
    copy_text(out, cap, clean);
}

static int sync_one_url_source(CustomSourceMeta *existing, const char *url, const char *name_hint,
                               bool notify_updates, char *err, size_t cap) {
    char resolved_url[2048] = "", resolved_name[128] = "";
    int gh = resolve_github_release_url(url, existing, resolved_url, sizeof resolved_url,
                                        resolved_name, sizeof resolved_name, err, cap);
    if (gh < 0) {
        if (existing) record_source_error(existing->id, err);
        return -1;
    }
    const char *fetch_url = gh > 0 ? resolved_url : url;

    FetchBuf fb = {0};
    long status = 0;
    char hint[128] = "";
    if (name_hint && *name_hint) copy_text(hint, sizeof hint, name_hint);
    else if (resolved_name[0]) copy_text(hint, sizeof hint, resolved_name);
    else url_basename_hint(fetch_url, hint, sizeof hint);

    /* Conditional GET returns 304 fast when unchanged cleanly. */
    if (fetch_custom_url(fetch_url, existing ? existing->etag : NULL, existing ? existing->modified : NULL,
                         &fb, &status, err, cap)) {
        if (existing) record_source_error(existing->id, err);
        return -1;
    }
    if (status == 304 && existing) {
        pthread_mutex_lock(&cs.mutex);
        for (size_t i = 0; i < cs.source_count; i++) {
            if (!strcmp(cs.sources[i].id, existing->id)) {
                cs.sources[i].checked_at = time(NULL);
                cs.sources[i].error[0] = 0;
                manifest_save_locked();
                break;
            }
        }
        pthread_mutex_unlock(&cs.mutex);
        free(fb.data);
        return 0;
    }

    bool ver_changed = false;
    char old_ver[64] = "";
    int rc = parse_and_store_payload(fb.data, fb.size, hint, "url", url, fb.etag, fb.modified,
                                     existing, &ver_changed, old_ver, err, cap);
    free(fb.data);
    if (rc != 200) {
        if (existing) record_source_error(existing->id, err);
        return -1;
    }
    if (notify_updates && existing && ver_changed) {
        char updated_name[128] = "", new_ver[64] = "";
        pthread_mutex_lock(&cs.mutex);
        for (size_t i = 0; i < cs.source_count; i++) {
            if (!strcmp(cs.sources[i].id, existing->id)) {
                copy_text(updated_name, sizeof updated_name, cs.sources[i].name);
                copy_text(new_ver, sizeof new_ver, cs.sources[i].version);
                break;
            }
        }
        pthread_mutex_unlock(&cs.mutex);
        if (updated_name[0]) notify_custom_source_update(updated_name, new_ver);
    }
    return 0;
}

static time_t check_interval_seconds(void) {
#ifdef ORBIT_TEST
    const char *env = getenv("ORBIT_TEST_CUSTOM_SOURCE_INTERVAL");
    if (env && atoi(env) > 0) return (time_t)atoi(env);
#endif
    return CUSTOM_CHECK_INTERVAL;
}

/* Schedules the next automatic check based on persisted checked_at timestamps
 * so consoles that power off between sessions still auto-update on startup. */
static time_t compute_next_check_locked(time_t now) {
    time_t interval = check_interval_seconds();
    time_t earliest = now + interval;
    bool has_due = false;
    for (size_t i = 0; i < cs.source_count; i++) {
        if (!cs.sources[i].enabled || !cs.sources[i].url[0]) continue;
        time_t due = cs.sources[i].checked_at > 0 ? cs.sources[i].checked_at + interval : 0;
        if (due <= now) {
            has_due = true;
            break;
        }
        if (due < earliest) earliest = due;
    }
    if (has_due) {
#ifdef ORBIT_TEST
        const char *env = getenv("ORBIT_TEST_CUSTOM_SOURCE_INTERVAL");
        if (env && atoi(env) > 0) return now + 1;
#endif
        return now + 10;
    }
    return earliest;
}

static void *sync_worker_fn(void *unused) {
    (void)unused;
    pthread_mutex_lock(&cs.mutex);
    cs.next_check = compute_next_check_locked(time(NULL));
    while (!cs.stop) {
        while (!cs.stop && !cs.pending.active) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            time_t wait = cs.next_check - time(NULL);
            if (wait <= 0) break;
            if (wait > 60) wait = 60;
            ts.tv_sec += wait;
            pthread_cond_timedwait(&cs.wake, &cs.mutex, &ts);
        }
        if (cs.stop) break;

        if (cs.pending.active) {
            SyncTask task = cs.pending;
            cs.pending.active = false;
            copy_text(cs.task_state, sizeof cs.task_state, "working");
            copy_text(cs.task_message, sizeof cs.task_message,
                      task.kind == 1 ? "Fetching custom source…" : "Checking custom sources for updates…");
            pthread_mutex_unlock(&cs.mutex);

            char err[256] = "";
            int failures = 0;
            if (task.kind == 1) {
                if (sync_one_url_source(NULL, task.url, task.name_hint, false, err, sizeof err))
                    failures++;
            } else {
                CustomSourceMeta list[CUSTOM_SOURCES_MAX];
                size_t count = 0;
                pthread_mutex_lock(&cs.mutex);
                for (size_t i = 0; i < cs.source_count; i++) {
                    if (!cs.sources[i].url[0]) continue;
                    if (task.kind == 2 && strcmp(cs.sources[i].id, task.target_id) != 0) continue;
                    list[count++] = cs.sources[i];
                }
                pthread_mutex_unlock(&cs.mutex);
                for (size_t i = 0; i < count && !cs.stop; i++) {
                    char one_err[256] = "";
                    if (sync_one_url_source(&list[i], list[i].url, list[i].name, true, one_err, sizeof one_err)) {
                        failures++;
                        if (!err[0]) copy_text(err, sizeof err, one_err);
                    }
                }
            }

            pthread_mutex_lock(&cs.mutex);
            copy_text(cs.task_state, sizeof cs.task_state, failures ? "error" : "done");
            copy_text(cs.task_message, sizeof cs.task_message, failures ? err : "Custom sources updated.");
            cs.next_check = compute_next_check_locked(time(NULL));
            continue;
        }

        if (time(NULL) >= cs.next_check) {
            time_t now = time(NULL);
            time_t interval = check_interval_seconds();
            CustomSourceMeta list[CUSTOM_SOURCES_MAX];
            size_t count = 0;
            for (size_t i = 0; i < cs.source_count; i++) {
                if (!cs.sources[i].enabled || !cs.sources[i].url[0]) continue;
                if (cs.sources[i].checked_at <= 0 || now - cs.sources[i].checked_at >= interval)
                    list[count++] = cs.sources[i];
            }
            cs.next_check = now + interval;
            pthread_mutex_unlock(&cs.mutex);

            for (size_t i = 0; i < count; i++) {
                pthread_mutex_lock(&cs.mutex);
                bool stop = cs.stop;
                pthread_mutex_unlock(&cs.mutex);
                if (stop) break;
                char err[256] = "";
                sync_one_url_source(&list[i], list[i].url, list[i].name, true, err, sizeof err);
            }
            pthread_mutex_lock(&cs.mutex);
            time_t after = time(NULL);
            time_t next = compute_next_check_locked(after);
            time_t min_gap = interval < 5 ? interval : 5;
            if (next < after + min_gap) next = after + interval;
            cs.next_check = next;
        }
    }
    pthread_mutex_unlock(&cs.mutex);
    return NULL;
}

/* ---- Async direct-download probe worker ---- */

static void *dl_worker_fn(void *unused) {
    (void)unused;
    pthread_mutex_lock(&cs.dl.lock);
    while (!cs.stop) {
        while (!cs.stop && !cs.dl.pending)
            pthread_cond_wait(&cs.dl.wake, &cs.dl.lock);
        if (cs.stop) break;
        cs.dl.pending = false;
        Release r = cs.dl.release;
        Storage pin = cs.dl.drive;
        bool auto_inst = cs.dl.auto_install;
        bool has_auto = cs.dl.has_auto_install;
        pthread_mutex_unlock(&cs.dl.lock);

        char err[256] = "", job_id[24] = "";
        LinkProbe probe;
        atomic_bool cancel = false;
        int invalid = transfer_probe_link(&r, &cancel, &probe, err, sizeof err);
        if (!invalid) {
            char probed_name[sizeof r.filename] = "";
            if (probe.disposition[0] && provider_content_filename(probe.disposition, probed_name, sizeof probed_name)) {
                clean_custom_filename(probed_name, r.filename, sizeof r.filename);
            } else if (!r.filename[0]) {
                link_filename(probe.disposition, probe.final_url, r.url, r.filename, sizeof r.filename);
            }
            if (!r.filename[0]) copy_text(r.filename, sizeof r.filename, "download.pkg");
            if (!r.title[0]) copy_text(r.title, sizeof r.title, r.filename);
            r.size = probe.size;
            char orig_fmt[12];
            copy_text(orig_fmt, sizeof orig_fmt, r.format);
            fill_custom_format(&r, orig_fmt);
        } else if (!err[0]) {
            copy_text(err, sizeof err, "This download link did not return a downloadable file.");
        }

        bool queued = false;
        if (!invalid) {
            pthread_mutex_lock(&orbit.mutex);
            Storage drives[ORBIT_MAX_STORAGE];
            size_t dcnt = storage_list(drives);
            Storage drive = {0};
            bool have_drive = false;
            for (size_t i = 0; i < dcnt; i++) {
                if (!strcmp(drives[i].id, pin.id) && drives[i].device == pin.device &&
                    drives[i].inode == pin.inode) {
                    drive = drives[i];
                    have_drive = true;
                    break;
                }
            }
            if (!have_drive) {
                copy_text(err, sizeof err, "Reconnect the selected drive first.");
            } else {
                Job *job = NULL;
                int code = job_create_link_options_locked(&r, &drive, probe.etag, probe.modified,
                                                          has_auto ? auto_inst : orbit.auto_install,
                                                          NULL, err, sizeof err, &job);
                if ((code == 200 || code == 201) && job) {
                    copy_text(job_id, sizeof job_id, job->id);
                    queued = true;
                }
            }
            pthread_mutex_unlock(&orbit.mutex);
        }

        pthread_mutex_lock(&cs.dl.lock);
        copy_text(cs.dl.state, sizeof cs.dl.state, queued ? "queued" : "failed");
        copy_text(cs.dl.message, sizeof cs.dl.message, queued ? "Added to Downloads." : err);
        copy_text(cs.dl.job_id, sizeof cs.dl.job_id, job_id);
        memset(&cs.dl.release, 0, sizeof cs.dl.release);
    }
    pthread_mutex_unlock(&cs.dl.lock);
    return NULL;
}

/* ---- Local file scanning and opening on USB / internal storage ---- */

static bool is_source_filename(const char *name) {
    return ends_with_nocase(name, ".gssource") || ends_with_nocase(name, ".json");
}

static void scan_dir_recursive(int dir_fd, const Storage *d, const char *prefix, int depth, cJSON *out) {
    if (dir_fd < 0 || depth > 2 || cJSON_GetArraySize(out) >= 100) return;
    int dup_fd = dup(dir_fd);
    if (dup_fd < 0) return;
    DIR *dp = fdopendir(dup_fd);
    if (!dp) { close(dup_fd); return; }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL && cJSON_GetArraySize(out) < 100) {
        if (!de->d_name[0] || de->d_name[0] == '.') continue;
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW)) continue;
        char rel[256];
        snprintf(rel, sizeof rel, "%s%s%s", prefix, *prefix ? "/" : "", de->d_name);
        if (S_ISREG(st.st_mode) && is_source_filename(de->d_name) && st.st_size > 0 &&
            (uint64_t)st.st_size <= CUSTOM_SOURCE_MAX_BYTES) {
            cJSON *item = cJSON_CreateObject();
            cJSON_AddStringToObject(item, "storageId", d->id);
            cJSON_AddStringToObject(item, "driveLabel", d->label);
            cJSON_AddStringToObject(item, "path", rel);
            cJSON_AddStringToObject(item, "name", de->d_name);
            cJSON_AddNumberToObject(item, "sizeBytes", (double)st.st_size);
            cJSON_AddItemToArray(out, item);
        } else if (S_ISDIR(st.st_mode) && depth < 2 && strcasecmp(de->d_name, "homebrew")) {
            int sub = openat(dir_fd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (sub >= 0) {
                scan_dir_recursive(sub, d, rel, depth + 1, out);
                close(sub);
            }
        }
    }
    closedir(dp);
}

cJSON *custom_sources_scan_files(void) {
    cJSON *a = cJSON_CreateArray();
    Storage drives[ORBIT_MAX_STORAGE];
    size_t count = storage_list(drives);
    for (size_t i = 0; i < count; i++) {
        int fd = open(drives[i].root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (fd >= 0) {
            scan_dir_recursive(fd, &drives[i], "", 0, a);
            close(fd);
        }
    }
    return a;
}

static unsigned char *read_storage_file(const char *storage_id, const char *rel_path, size_t *out_len,
                                        char *name_out, size_t name_cap, char *err, size_t cap) {
    Storage drives[ORBIT_MAX_STORAGE];
    size_t count = storage_list(drives);
    const Storage *target = NULL;
    for (size_t i = 0; i < count; i++)
        if (!strcmp(drives[i].id, storage_id)) { target = &drives[i]; break; }
    if (!target) { copy_text(err, cap, "Selected storage is not connected."); return NULL; }
    if (!rel_path || !*rel_path || rel_path[0] == '/') {
        copy_text(err, cap, "Choose a .gssource or .json file on that drive.");
        return NULL;
    }
    int cur = open(target->root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (cur < 0) { copy_text(err, cap, "Cannot open selected drive."); return NULL; }

    char path_copy[512];
    copy_text(path_copy, sizeof path_copy, rel_path);
    char *saveptr = NULL;
    char *seg = strtok_r(path_copy, "/", &saveptr);
    int file_fd = -1;
    while (seg) {
        char *next = strtok_r(NULL, "/", &saveptr);
        if (!strcmp(seg, ".") || !strcmp(seg, "..") || seg[0] == '.') {
            close(cur);
            copy_text(err, cap, "Invalid file path.");
            return NULL;
        }
        if (!next) {
            copy_text(name_out, name_cap, seg);
            file_fd = openat(cur, seg, O_RDONLY | O_NOFOLLOW);
            break;
        }
        int sub = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        close(cur);
        cur = sub;
        if (cur < 0) { copy_text(err, cap, "Cannot open folder on drive."); return NULL; }
        seg = next;
    }
    if (cur >= 0) close(cur);
    if (file_fd < 0) { copy_text(err, cap, "Could not open custom source file on drive."); return NULL; }
    unsigned char *buf = read_fd_bounded(file_fd, CUSTOM_SOURCE_MAX_BYTES, out_len);
    close(file_fd);
    if (!buf) copy_text(err, cap, "Custom source file is unreadable or exceeds 16 MiB.");
    return buf;
}

/* ---- Game options resolution ---- */

static const cJSON *lookup_package_array(const cJSON *pkg_root, const CustomTitle *t) {
    const cJSON *titles = cJSON_GetObjectItemCaseSensitive(pkg_root, "titles");
    if (cJSON_IsObject(titles) && t->raw_key) {
        const cJSON *exact = cJSON_GetObjectItemCaseSensitive(titles, t->raw_key);
        if (cJSON_IsArray(exact)) return exact;
        const cJSON *child = NULL;
        cJSON_ArrayForEach(child, titles) {
            if (child->string && !strcasecmp(child->string, t->raw_key) && cJSON_IsArray(child))
                return child;
        }
    }
    const cJSON *flat = cJSON_GetObjectItemCaseSensitive(pkg_root, "packages");
    return cJSON_IsArray(flat) ? flat : NULL;
}

static bool text_mentions_lang_patch(const char *s);

static void clean_option_label(const char *raw, char *out, size_t cap) {
    if (!cap) return;
    out[0] = 0;
    if (!raw || !*raw) return;
    size_t used = 0;
    for (const unsigned char *p = (const unsigned char *)raw; *p && used + 1 < cap; ) {
        /* Strip decorative arrow glyph U+21DB (E2 87 9B). */
        if (p[0] == 0xE2 && p[1] == 0x87 && p[2] == 0x9B) { p += 3; continue; }
        /* Normalize UTF-8 NBSP (C2 A0) to single space. */
        if (p[0] == 0xC2 && p[1] == 0xA0) {
            if (used && out[used - 1] != ' ') out[used++] = ' ';
            p += 2;
            continue;
        }
        if (*p == '\r' || *p == '\n' || *p == '\t' || *p == ' ') {
            if (used && out[used - 1] != ' ') out[used++] = ' ';
            p++;
            continue;
        }
        if (*p < 0x20 || *p == 0x7f) { p++; continue; }
        out[used++] = (char)*p++;
    }
    while (used && out[used - 1] == ' ') used--;
    out[used] = 0;
}

static cJSON *option_json_and_cache(const CustomSourceMeta *src, const CustomTitle *t, const cJSON *pkg,
                                    int idx, const char *fallback_kind, const char *fallback_ver,
                                    const char *fallback_pw) {
    static const char *const url_keys[] = {"url", "pkgUrl", "pkg_url", "pkg", "downloadUrl", "download_url", "link", "fileUrl"};
    static const char *const name_keys[] = {"filename", "fileName", "name", "label"};
    static const char *const ver_keys[] = {"version", "ver", "appVersion", "updateVersion"};
    static const char *const sha_keys[] = {"sha256", "sha_256", "hash", "checksum"};
    static const char *const size_keys[] = {"sizeBytes", "size_bytes", "size"};
    static const char *const kind_keys[] = {"kind", "type", "category"};
    const char *raw_url = json_str_any(pkg, url_keys, 8);
    if (!*raw_url) return NULL;

    const char *access_type = json_text(pkg, "accessType");
    const char *raw_hoster = json_text(pkg, "hoster");
    PkgClass cls;
    classify_pkg_url(raw_url, access_type, raw_hoster, src->name, &cls);

    const char *raw_name = json_str_any(pkg, name_keys, 3);
    char filename[160] = "";
    clean_custom_filename(*raw_name ? raw_name : cls.inferred_name, filename, sizeof filename);
    if (!filename[0] && !strcmp(cls.mode, "direct"))
        link_filename(NULL, cls.clean_url, cls.clean_url, filename, sizeof filename);

    const char *kind = json_str_any(pkg, kind_keys, 3);
    if (!*kind) kind = fallback_kind;
    const char *ver = json_str_any(pkg, ver_keys, 4);
    if (!*ver) ver = fallback_ver;
    if (!*ver) ver = t->version;
    const char *pw = json_text(pkg, "archivePassword");
    if (!*pw) pw = json_text(pkg, "password");
    if (!*pw) {
        const cJSON *pws = cJSON_GetObjectItemCaseSensitive(pkg, "archivePasswords");
        if (cJSON_IsArray(pws) && cJSON_GetArraySize(pws) > 0) {
            const cJSON *first = cJSON_GetArrayItem(pws, 0);
            if (cJSON_IsString(first)) pw = first->valuestring;
        }
    }
    if (!*pw) pw = fallback_pw;

    char sha[65] = "";
    valid_sha256_str(json_str_any(pkg, sha_keys, 4), sha);
    int64_t size = json_i64_any(pkg, size_keys, 3);
    char reg[8] = "";
    normalize_region(json_text(pkg, "region"), reg);
    if (!reg[0]) copy_text(reg, sizeof reg, t->region);
    const char *raw_label = json_text(pkg, "label");
    if (!*raw_label) raw_label = *raw_name ? raw_name : kind_label(kind);
    char clean_lbl[192] = "";
    clean_option_label(raw_label, clean_lbl, sizeof clean_lbl);
    if (!clean_lbl[0]) copy_text(clean_lbl, sizeof clean_lbl, kind_label(kind));

    bool is_lang_patch = text_mentions_lang_patch(clean_lbl) || text_mentions_lang_patch(filename);
    const char *req_fw = json_text(pkg, "requiredFirmware");
    char group_id[64] = "";
    const char *raw_gid = json_text(pkg, "groupId");
    if (*raw_gid) {
        copy_text(group_id, sizeof group_id, raw_gid);
    } else {
        char gmat[384], ghex[17];
        snprintf(gmat, sizeof gmat, "%s\n%s\n%s\n%s", src->id, t->title_id, kind && *kind ? kind : "package", clean_lbl);
        short_hash(gmat, ghex);
        snprintf(group_id, sizeof group_id, "grp-%s", ghex);
    }

    const char *game_id = t->group_key[0] ? t->group_key : t->key;
    char id_mat[2560], id_hex[17], opt_id[24];
    snprintf(id_mat, sizeof id_mat, "%s\n%s\n%d\n%s", src->id, t->key, idx, cls.clean_url);
    short_hash(id_mat, id_hex);
    snprintf(opt_id, sizeof opt_id, "cs-%s", id_hex);

    Release rel = {0};
    copy_text(rel.id, sizeof rel.id, opt_id);
    copy_text(rel.custom_source_id, sizeof rel.custom_source_id, src->id);
    copy_text(rel.game_id, sizeof rel.game_id, game_id);
    copy_text(rel.title_id, sizeof rel.title_id, t->title_id);
    copy_text(rel.platform, sizeof rel.platform, "ps4");
    if (is_lang_patch)
        snprintf(rel.title, sizeof rel.title, "%s (%s)", t->title, clean_lbl);
    else if (kind && (!strcasecmp(kind, "dlc") || !strcasecmp(kind, "update") || !strcasecmp(kind, "backport")))
        snprintf(rel.title, sizeof rel.title, "%s (%s)", t->title, kind_label(kind));
    else
        copy_text(rel.title, sizeof rel.title, t->title);
    copy_text(rel.filename, sizeof rel.filename, filename);
    copy_text(rel.source, sizeof rel.source, cls.source[0] ? cls.source : "custom");
    copy_text(rel.url, sizeof rel.url, cls.clean_url);
    if (!strcmp(cls.mode, "provider"))
        copy_text(rel.browser_url, sizeof rel.browser_url, cls.clean_url);
    copy_text(rel.sha256, sizeof rel.sha256, sha);
    copy_text(rel.archive_password, sizeof rel.archive_password, pw);
    if (*req_fw) copy_text(rel.required_firmware, sizeof rel.required_firmware, req_fw);
    rel.size = size;
    fill_custom_format(&rel, !strcmp(cls.mode, "direct") ? "PKG" : "Unknown");

    if (strcmp(cls.mode, "external") != 0) cache_release_locked(&rel);

    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "id", rel.id);
    cJSON_AddStringToObject(o, "gameId", game_id);
    cJSON_AddStringToObject(o, "customGameId", game_id);
    cJSON_AddStringToObject(o, "titleId", t->title_id);
    cJSON_AddStringToObject(o, "platform", "ps4");
    cJSON_AddStringToObject(o, "title", rel.title);
    cJSON_AddStringToObject(o, "provider", cls.provider);
    cJSON_AddStringToObject(o, "sourceId", strcmp(cls.mode, "provider") == 0 ? rel.source : "custom");
    cJSON_AddStringToObject(o, "customSourceId", src->id);
    cJSON_AddStringToObject(o, "customSourceName", src->name);
    cJSON_AddStringToObject(o, "format", rel.format);
    if (rel.compression[0]) {
        cJSON_AddStringToObject(o, "compression", rel.compression);
        cJSON_AddStringToObject(o, "archiveContents", "unverified");
    }
    if (reg[0]) cJSON_AddStringToObject(o, "region", reg);
    cJSON_AddStringToObject(o, "version", ver);
    cJSON_AddStringToObject(o, "filename", rel.filename);
    cJSON_AddStringToObject(o, "label", clean_lbl);
    cJSON_AddStringToObject(o, "packageKind", kind && *kind ? kind : "package");
    cJSON_AddStringToObject(o, "groupId", group_id);
    if (*req_fw) cJSON_AddStringToObject(o, "requiredFirmware", req_fw);
    if (is_lang_patch) cJSON_AddBoolToObject(o, "languagePatch", true);
    cJSON_AddNumberToObject(o, "sizeBytes", (double)rel.size);
    if (sha[0]) cJSON_AddStringToObject(o, "sha256", sha);
    if (pw && *pw) cJSON_AddStringToObject(o, "archivePassword", pw);
    cJSON_AddStringToObject(o, "downloadMode", cls.mode);
    cJSON_AddStringToObject(o, "hoster", cls.hoster);
    if (!strcmp(cls.mode, "external")) {
        cJSON_AddStringToObject(o, "externalUrl", cls.clean_url);
        cJSON_AddBoolToObject(o, "browserAvailable", false);
        cJSON_AddBoolToObject(o, "directAvailable", false);
    } else if (!strcmp(cls.mode, "provider")) {
        cJSON_AddBoolToObject(o, "browserAvailable", true);
        cJSON_AddBoolToObject(o, "directAvailable", false);
    } else {
        cJSON_AddBoolToObject(o, "browserAvailable", false);
        cJSON_AddBoolToObject(o, "directAvailable", true);
    }
    if (*json_text(pkg, "sourcePageUrl"))
        cJSON_AddStringToObject(o, "sourcePageUrl", json_text(pkg, "sourcePageUrl"));
    cJSON_AddBoolToObject(o, "customSource", true);
    cJSON_AddBoolToObject(o, "consoleVerified", false);
    return o;
}

/* ---- Public API implementations ---- */

int custom_sources_load(void) {
    pthread_mutex_lock(&cs.mutex);
    if (cs.loaded) { pthread_mutex_unlock(&cs.mutex); return 0; }
    cs.loaded = true;
    if (ensure_cs_dir_locked()) { pthread_mutex_unlock(&cs.mutex); return 0; }
    int fd = openat(cs.dir_fd, "manifest.json", O_RDONLY | O_NOFOLLOW);
    if (fd >= 0) {
        size_t len = 0;
        unsigned char *raw = read_fd_bounded(fd, 2 * 1024 * 1024, &len);
        close(fd);
        if (raw) {
            cJSON *root = cJSON_ParseWithLength((const char *)raw, len);
            free(raw);
            const cJSON *arr = cJSON_GetObjectItemCaseSensitive(root, "sources"), *s;
            bool migrated_urls = false;
            cJSON_ArrayForEach(s, arr) {
                if (!cJSON_IsObject(s) || cs.source_count >= CUSTOM_SOURCES_MAX) continue;
                CustomSourceMeta *m = &cs.sources[cs.source_count];
                memset(m, 0, sizeof *m);
                copy_text(m->id, sizeof m->id, json_text(s, "id"));
                copy_text(m->file_key, sizeof m->file_key, json_text(s, "fileKey"));
                copy_text(m->name, sizeof m->name, json_text(s, "name"));
                copy_text(m->version, sizeof m->version, json_text(s, "version"));
                copy_text(m->previous_version, sizeof m->previous_version, json_text(s, "previousVersion"));
                copy_text(m->description, sizeof m->description, json_text(s, "description"));
                copy_text(m->publisher, sizeof m->publisher, json_text(s, "publisher"));
                copy_text(m->url, sizeof m->url, json_text(s, "url"));
                copy_text(m->origin, sizeof m->origin, json_text(s, "origin"));
                copy_text(m->kind, sizeof m->kind, json_text(s, "kind"));
                copy_text(m->etag, sizeof m->etag, json_text(s, "etag"));
                copy_text(m->modified, sizeof m->modified, json_text(s, "modified"));
                copy_text(m->file_hash, sizeof m->file_hash, json_text(s, "fileHash"));
                copy_text(m->error, sizeof m->error, json_text(s, "error"));
                m->enabled = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(s, "enabled"));
                m->updated_recently = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(s, "updatedRecently"));
                m->url_cleared = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(s, "urlCleared"));
                m->added_at = (time_t)json_int(s, "addedAt");
                m->updated_at = (time_t)json_int(s, "updatedAt");
                m->checked_at = (time_t)json_int(s, "checkedAt");
                m->title_count = (int)json_int(s, "titleCount");
                m->release_count = (int)json_int(s, "releaseCount");
                if (!m->url[0] && !m->url_cleared) {
                    char def_url[2048] = "";
                    if (known_default_update_url(m->id, def_url, sizeof def_url) && custom_source_url_allowed(def_url)) {
                        copy_text(m->url, sizeof m->url, def_url);
                        migrated_urls = true;
                    }
                }
                if (m->id[0] && m->file_key[0]) cs.source_count++;
            }
            cJSON_Delete(root);
            if (migrated_urls) manifest_save_locked();
        }
    }
    rebuild_enabled_titles_locked();
    unsigned rev = cs.revision;
    pthread_mutex_unlock(&cs.mutex);
    sync_orbit_revision(rev);
    return 0;
}

int custom_sources_start(void) {
    custom_sources_load();
    pthread_attr_t attr;
    if (pthread_attr_init(&attr)) return -1;
    pthread_attr_setstacksize(&attr, ORBIT_THREAD_STACK);
    pthread_mutex_lock(&cs.mutex);
    cs.stop = false;
    int rc = pthread_create(&cs.thread, &attr, sync_worker_fn, NULL);
    cs.started = !rc;
    pthread_mutex_unlock(&cs.mutex);
    if (!rc) {
        pthread_mutex_lock(&cs.dl.lock);
        int drc = pthread_create(&cs.dl_thread, &attr, dl_worker_fn, NULL);
        cs.dl_started = !drc;
        pthread_mutex_unlock(&cs.dl.lock);
        if (drc) rc = drc;
    }
    pthread_attr_destroy(&attr);
    return rc;
}

void custom_sources_stop(void) {
    pthread_mutex_lock(&cs.mutex);
    cs.stop = true;
    bool join_sync = cs.started;
    cs.started = false;
    pthread_cond_broadcast(&cs.wake);
    pthread_mutex_unlock(&cs.mutex);

    pthread_mutex_lock(&cs.dl.lock);
    bool join_dl = cs.dl_started;
    cs.dl_started = false;
    pthread_cond_broadcast(&cs.dl.wake);
    pthread_mutex_unlock(&cs.dl.lock);

    if (join_sync) pthread_join(cs.thread, NULL);
    if (join_dl) pthread_join(cs.dl_thread, NULL);

    pthread_mutex_lock(&cs.mutex);
    for (size_t i = 0; i < cs.title_count; i++) title_free(&cs.titles[i]);
    free(cs.titles);
    cs.titles = NULL;
    cs.title_count = 0;
    if (cs.dir_fd >= 0) { close(cs.dir_fd); cs.dir_fd = -1; }
    pthread_mutex_unlock(&cs.mutex);
}

cJSON *custom_sources_status(void) {
    pthread_mutex_lock(&orbit.mutex);
    bool only = orbit.custom_sources_only;
    pthread_mutex_unlock(&orbit.mutex);

    pthread_mutex_lock(&cs.mutex);
    cJSON *root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "customSourcesOnly", only);
    cJSON_AddNumberToObject(root, "revision", cs.revision);
    cJSON_AddStringToObject(root, "taskState", cs.task_state);
    cJSON_AddStringToObject(root, "taskMessage", cs.task_message);
    cJSON_AddBoolToObject(root, "busy", cs.pending.active || !strcmp(cs.task_state, "working"));
    cJSON *arr = cJSON_AddArrayToObject(root, "sources");
    for (size_t i = 0; i < cs.source_count; i++) {
        const CustomSourceMeta *m = &cs.sources[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "id", m->id);
        cJSON_AddStringToObject(o, "name", m->name);
        cJSON_AddStringToObject(o, "kind", m->kind);
        cJSON_AddStringToObject(o, "version", m->version);
        cJSON_AddStringToObject(o, "previousVersion", m->previous_version);
        cJSON_AddStringToObject(o, "description", m->description);
        cJSON_AddStringToObject(o, "publisher", m->publisher);
        cJSON_AddStringToObject(o, "url", m->url);
        cJSON_AddStringToObject(o, "origin", m->origin);
        cJSON_AddBoolToObject(o, "enabled", m->enabled);
        cJSON_AddBoolToObject(o, "updatedRecently", m->updated_recently);
        cJSON_AddNumberToObject(o, "titleCount", m->title_count);
        cJSON_AddNumberToObject(o, "releaseCount", m->release_count);
        cJSON_AddNumberToObject(o, "addedAt", (double)m->added_at);
        cJSON_AddNumberToObject(o, "updatedAt", (double)m->updated_at);
        cJSON_AddNumberToObject(o, "checkedAt", (double)m->checked_at);
        cJSON_AddStringToObject(o, "error", m->error);
        cJSON_AddItemToArray(arr, o);
    }
    pthread_mutex_unlock(&cs.mutex);
    return root;
}

void custom_sources_set_only(bool only) {
    pthread_mutex_lock(&orbit.mutex);
    if (orbit.custom_sources_only != only) {
        orbit.custom_sources_only = only;
        orbit.catalog_revision++;
        state_save_locked();
        pthread_cond_broadcast(&orbit.changed);
    }
    pthread_mutex_unlock(&orbit.mutex);
}

int custom_sources_action(const cJSON *input, char *error, size_t cap) {
    const char *action = json_text(input, "action");
    if (!*action) { copy_text(error, cap, "Expected custom source action."); return 400; }

    if (!strcmp(action, "settings")) {
        const cJSON *only = cJSON_GetObjectItemCaseSensitive(input, "customSourcesOnly");
        if (!cJSON_IsBool(only)) { copy_text(error, cap, "Expected customSourcesOnly boolean."); return 400; }
        custom_sources_set_only(cJSON_IsTrue(only));
        return 200;
    }

    if (!strcmp(action, "add-url")) {
        char url[2048] = "";
        normalize_url_text(json_text(input, "url"), url, sizeof url);
        if (!custom_source_url_allowed(url)) {
            copy_text(error, cap, "Paste a custom source link that starts with https://.");
            return 400;
        }
        pthread_mutex_lock(&cs.mutex);
        if (!cs.started || cs.stop) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Custom sources worker is unavailable.");
            return 503;
        }
        if (cs.pending.active || !strcmp(cs.task_state, "working")) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Already fetching or updating a custom source. Wait a moment.");
            return 409;
        }
        memset(&cs.pending, 0, sizeof cs.pending);
        cs.pending.active = true;
        cs.pending.kind = 1;
        copy_text(cs.pending.url, sizeof cs.pending.url, url);
        copy_text(cs.pending.name_hint, sizeof cs.pending.name_hint, json_text(input, "name"));
        copy_text(cs.task_state, sizeof cs.task_state, "working");
        copy_text(cs.task_message, sizeof cs.task_message, "Fetching custom source…");
        pthread_cond_signal(&cs.wake);
        pthread_mutex_unlock(&cs.mutex);
        return 202;
    }

    if (!strcmp(action, "set-url")) {
        const char *id = json_text(input, "id");
        if (!*id) {
            copy_text(error, cap, "Select a custom source.");
            return 400;
        }
        char url[2048] = "";
        normalize_url_text(json_text(input, "url"), url, sizeof url);
        if (url[0] && !custom_source_url_allowed(url)) {
            copy_text(error, cap, "Paste an update link starting with https:// (.gssource, .json, or GitHub releases).");
            return 400;
        }
        const cJSON *ref = cJSON_GetObjectItemCaseSensitive(input, "refresh");
        bool want_refresh = url[0] && (!cJSON_IsBool(ref) || cJSON_IsTrue(ref));
        pthread_mutex_lock(&cs.mutex);
        ssize_t idx = -1;
        for (size_t i = 0; i < cs.source_count; i++)
            if (!strcmp(cs.sources[i].id, id)) { idx = (ssize_t)i; break; }
        if (idx < 0) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Unknown custom source.");
            return 404;
        }
        if (want_refresh && cs.started && !cs.stop &&
            (cs.pending.active || !strcmp(cs.task_state, "working"))) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Already checking custom sources.");
            return 409;
        }
        if (strcmp(cs.sources[idx].url, url) != 0) {
            copy_text(cs.sources[idx].url, sizeof cs.sources[idx].url, url);
            cs.sources[idx].etag[0] = 0;
            cs.sources[idx].modified[0] = 0;
            cs.sources[idx].error[0] = 0;
        }
        cs.sources[idx].url_cleared = (url[0] == 0);
        int mrc = manifest_save_locked();
        cs.revision++;
        unsigned rev = cs.revision;
        bool queued_refresh = false;
        if (!mrc && want_refresh && cs.started && !cs.stop) {
            memset(&cs.pending, 0, sizeof cs.pending);
            cs.pending.active = true;
            cs.pending.kind = 2;
            copy_text(cs.pending.target_id, sizeof cs.pending.target_id, id);
            copy_text(cs.task_state, sizeof cs.task_state, "working");
            copy_text(cs.task_message, sizeof cs.task_message, "Checking for custom source updates…");
            queued_refresh = true;
        } else {
            cs.next_check = compute_next_check_locked(time(NULL));
        }
        pthread_cond_signal(&cs.wake);
        pthread_mutex_unlock(&cs.mutex);
        sync_orbit_revision(rev);
        if (mrc) {
            copy_text(error, cap, "Could not save custom sources list.");
            return 503;
        }
        return queued_refresh ? 202 : 200;
    }

    if (!strcmp(action, "refresh") || !strcmp(action, "refresh-all")) {
        const char *id = json_text(input, "id");
        if (!strcmp(action, "refresh") && !*id) {
            copy_text(error, cap, "Select a custom source to refresh.");
            return 400;
        }
        pthread_mutex_lock(&cs.mutex);
        if (!cs.started || cs.stop) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Custom sources worker is unavailable.");
            return 503;
        }
        if (cs.pending.active || !strcmp(cs.task_state, "working")) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Already checking custom sources.");
            return 409;
        }
        bool found = !strcmp(action, "refresh-all");
        for (size_t i = 0; !found && i < cs.source_count; i++)
            if (!strcmp(cs.sources[i].id, id)) {
                if (!cs.sources[i].url[0]) {
                    pthread_mutex_unlock(&cs.mutex);
                    copy_text(error, cap, "USB or uploaded sources are updated by importing a new file.");
                    return 400;
                }
                found = true;
            }
        if (!found) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Unknown custom source.");
            return 404;
        }
        memset(&cs.pending, 0, sizeof cs.pending);
        cs.pending.active = true;
        cs.pending.kind = !strcmp(action, "refresh-all") ? 3 : 2;
        copy_text(cs.pending.target_id, sizeof cs.pending.target_id, id);
        copy_text(cs.task_state, sizeof cs.task_state, "working");
        copy_text(cs.task_message, sizeof cs.task_message, "Checking for custom source updates…");
        pthread_cond_signal(&cs.wake);
        pthread_mutex_unlock(&cs.mutex);
        return 202;
    }

    if (!strcmp(action, "add-file")) {
        const char *sid = json_text(input, "storageId"), *path = json_text(input, "path");
        size_t len = 0;
        char fname[128] = "";
        unsigned char *data = read_storage_file(sid, path, &len, fname, sizeof fname, error, cap);
        if (!data) return 400;
        if (ends_with_nocase(fname, ".gssource")) fname[strlen(fname) - 9] = 0;
        else if (ends_with_nocase(fname, ".json")) fname[strlen(fname) - 5] = 0;
        int rc = parse_and_store_payload(data, len, *json_text(input, "name") ? json_text(input, "name") : fname,
                                         "usb", NULL, NULL, NULL, NULL, NULL, NULL, error, cap);
        free(data);
        return rc;
    }

    if (!strcmp(action, "enable") || !strcmp(action, "disable") || !strcmp(action, "acknowledge")) {
        const char *id = json_text(input, "id");
        const cJSON *en = cJSON_GetObjectItemCaseSensitive(input, "enabled");
        bool want = !strcmp(action, "enable") ? (cJSON_IsBool(en) ? cJSON_IsTrue(en) : true) : false;
        pthread_mutex_lock(&cs.mutex);
        ssize_t idx = -1;
        for (size_t i = 0; i < cs.source_count; i++)
            if (!strcmp(cs.sources[i].id, id)) { idx = (ssize_t)i; break; }
        if (idx < 0) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Unknown custom source.");
            return 404;
        }
        if (!strcmp(action, "acknowledge")) {
            cs.sources[idx].updated_recently = false;
        } else {
            cs.sources[idx].enabled = want;
        }
        manifest_save_locked();
        if (strcmp(action, "acknowledge") != 0) rebuild_enabled_titles_locked();
        if (!strcmp(action, "enable") && want) {
            cs.next_check = compute_next_check_locked(time(NULL));
            pthread_cond_signal(&cs.wake);
        }
        unsigned rev = cs.revision;
        pthread_mutex_unlock(&cs.mutex);
        sync_orbit_revision(rev);
        if (strcmp(action, "acknowledge") != 0 && !want) pause_disabled_custom_jobs();
        return 200;
    }

    if (!strcmp(action, "remove")) {
        const char *id = json_text(input, "id");
        pthread_mutex_lock(&cs.mutex);
        ssize_t idx = -1;
        for (size_t i = 0; i < cs.source_count; i++)
            if (!strcmp(cs.sources[i].id, id)) { idx = (ssize_t)i; break; }
        if (idx < 0) {
            pthread_mutex_unlock(&cs.mutex);
            copy_text(error, cap, "Unknown custom source.");
            return 404;
        }
        char old_bin[64], old_idx[64];
        snprintf(old_bin, sizeof old_bin, "%s.bin", cs.sources[idx].file_key);
        snprintf(old_idx, sizeof old_idx, "%s.idx", cs.sources[idx].file_key);
        if (cs.dir_fd >= 0) {
            unlinkat(cs.dir_fd, old_bin, 0);
            unlinkat(cs.dir_fd, old_idx, 0);
        }
        for (size_t i = (size_t)idx + 1; i < cs.source_count; i++)
            cs.sources[i - 1] = cs.sources[i];
        cs.source_count--;
        manifest_save_locked();
        rebuild_enabled_titles_locked();
        unsigned rev = cs.revision;
        pthread_mutex_unlock(&cs.mutex);
        sync_orbit_revision(rev);
        pause_disabled_custom_jobs();
        return 200;
    }

    copy_text(error, cap, "Unsupported custom source action.");
    return 400;
}

int custom_sources_upload(const char *name, const unsigned char *data, size_t size, char *error, size_t cap) {
    char clean_name[128] = "";
    clean_custom_filename(name && *name ? name : "uploaded-source", clean_name, sizeof clean_name);
    if (ends_with_nocase(clean_name, ".gssource")) clean_name[strlen(clean_name) - 9] = 0;
    else if (ends_with_nocase(clean_name, ".json")) clean_name[strlen(clean_name) - 5] = 0;
    return parse_and_store_payload(data, size, clean_name, "upload", NULL, NULL, NULL, NULL,
                                   NULL, NULL, error, cap);
}

typedef struct {
    const cJSON *entry;
    const char *title_id;
    char norm_title[128];
    bool visible; /* true if built-in /api/v1/catalog currently emits this game */
    uint8_t rank; /* bit 4: visible, bit 3: ps4, bit 2: insights, bit 1: tags, bit 0: cover */
} CatRef;

typedef struct {
    const CustomTitle *t;
    size_t orig_idx;
} GroupSortItem;

static int cmp_cat_tid(const void *pa, const void *pb) {
    const CatRef *a = *(const CatRef *const *)pa;
    const CatRef *b = *(const CatRef *const *)pb;
    int c = strcmp(a->title_id, b->title_id);
    if (c != 0) return c;
    return (int)b->rank - (int)a->rank;
}

static int cmp_cat_title(const void *pa, const void *pb) {
    const CatRef *a = *(const CatRef *const *)pa;
    const CatRef *b = *(const CatRef *const *)pb;
    int c = strcmp(a->norm_title, b->norm_title);
    if (c != 0) return c;
    return (int)b->rank - (int)a->rank;
}

static const CatRef *find_cat_by_tid(CatRef *const *arr, size_t n, const char *tid) {
    if (!arr || !n || !tid || !*tid) return NULL;
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp(arr[mid]->title_id, tid) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && !strcmp(arr[lo]->title_id, tid) ? arr[lo] : NULL;
}

static const CatRef *find_cat_by_title(CatRef *const *arr, size_t n, const char *norm) {
    if (!arr || !n || !norm || !*norm) return NULL;
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp(arr[mid]->norm_title, norm) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && !strcmp(arr[lo]->norm_title, norm) ? arr[lo] : NULL;
}

static int cmp_group_sort(const void *pa, const void *pb) {
    const GroupSortItem *a = pa, *b = pb;
    int c = strcmp(a->t->group_key, b->t->group_key);
    if (c != 0) return c;
    return a->orig_idx < b->orig_idx ? -1 : (a->orig_idx > b->orig_idx ? 1 : 0);
}

char *custom_sources_catalog_json(size_t *length) {
    StrBuf sb = {0};
    sb_append(&sb, "[", 1);

    /* Lock order: always orbit.mutex BEFORE cs.mutex. */
    pthread_mutex_lock(&orbit.mutex);
    size_t cat_cap = cJSON_IsArray(orbit.catalog) ? (size_t)cJSON_GetArraySize(orbit.catalog) : 0;
    CatRef *refs = cat_cap ? calloc(cat_cap, sizeof *refs) : NULL;
    CatRef **by_tid = refs ? malloc(cat_cap * sizeof *by_tid) : NULL;
    CatRef **by_title = refs ? malloc(cat_cap * sizeof *by_title) : NULL;
    size_t ref_count = 0, tid_count = 0, title_count = 0;
    if (refs && by_tid && by_title) {
        bool src_ack = orbit.sources.notice_version == ORBIT_SOURCE_NOTICE_VERSION &&
                       orbit.sources.acknowledged_at > 0;
        const cJSON *entry = NULL;
        cJSON_ArrayForEach(entry, orbit.catalog) {
            if (!cJSON_IsObject(entry) || ref_count >= cat_cap) continue;
            const char *tid = json_text(entry, "titleId");
            const char *ttl = json_text(entry, "title");
            if (!*tid && !*ttl) continue;
            CatRef *r = &refs[ref_count++];
            r->entry = entry;
            r->title_id = tid;
            custom_sources_normalize_title(ttl, r->norm_title, sizeof r->norm_title);
            const cJSON *ins = cJSON_GetObjectItemCaseSensitive(entry, "insights");
            const cJSON *tgs = cJSON_GetObjectItemCaseSensitive(entry, "tags");
            bool is_ps4 = !strcmp(json_text(entry, "platform"), "ps4");
            const char *src_id = json_text(entry, "sourceId");
            r->visible = !orbit.custom_sources_only && is_ps4 && src_ack &&
                         (orbit.sources.enabled & source_flag(src_id)) != 0;
            uint8_t rank = 0;
            if (r->visible) rank |= 16;
            if (is_ps4) rank |= 8;
            if (cJSON_IsObject(ins)) rank |= 4;
            if (cJSON_IsArray(tgs) && cJSON_GetArraySize(tgs) > 0) rank |= 2;
            if (!strncmp(json_text(entry, "cover"), "https://", 8)) rank |= 1;
            r->rank = rank;
            if (*tid) by_tid[tid_count++] = r;
            if (r->norm_title[0]) by_title[title_count++] = r;
        }
        if (tid_count > 1) qsort(by_tid, tid_count, sizeof *by_tid, cmp_cat_tid);
        if (title_count > 1) qsort(by_title, title_count, sizeof *by_title, cmp_cat_title);
    }

    pthread_mutex_lock(&cs.mutex);
    GroupSortItem *order = cs.title_count ? malloc(cs.title_count * sizeof *order) : NULL;
    size_t enabled_count = 0;
    if (order) {
        for (size_t i = 0; i < cs.title_count; i++) {
            const CustomTitle *t = &cs.titles[i];
            if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
            order[enabled_count].t = t;
            order[enabled_count].orig_idx = i;
            enabled_count++;
        }
        if (enabled_count > 1) qsort(order, enabled_count, sizeof *order, cmp_group_sort);
    }

    for (size_t run_start = 0; run_start < enabled_count; ) {
        const char *gkey = order[run_start].t->group_key;
        size_t run_end = run_start + 1;
        while (run_end < enabled_count && !strcmp(order[run_end].t->group_key, gkey))
            run_end++;

        /* Match this merged custom game against Orbit's embedded catalog by CUSA first, then title. */
        const CatRef *best_ref = NULL;
        const char *best_icon = NULL;
        bool any_art = false;
        for (size_t j = run_start; j < run_end; j++) {
            const CustomTitle *t = order[j].t;
            if (t->icon && t->icon[0]) {
                any_art = true;
                if (!best_icon) best_icon = t->icon;
            }
            if (is_valid_cusa_tid(t->title_id)) any_art = true;
            if (t->title_id[0]) {
                const CatRef *hit = find_cat_by_tid(by_tid, tid_count, t->title_id);
                if (hit && (!best_ref || hit->rank > best_ref->rank)) best_ref = hit;
            }
        }
        if (!best_ref && order[run_start].t->title) {
            char gnorm[128] = "";
            custom_sources_normalize_title(order[run_start].t->title, gnorm, sizeof gnorm);
            best_ref = find_cat_by_title(by_title, title_count, gnorm);
        }

        const cJSON *cat_e = best_ref ? best_ref->entry : NULL;
        const char *cat_gid = (best_ref && best_ref->visible) ? json_text(cat_e, "gameId") : "";
        const char *emit_gid = cat_gid[0] ? cat_gid : gkey;
        const char *cat_cover = cat_e ? json_text(cat_e, "cover") : "";
        const char *cat_hero = cat_e ? json_text(cat_e, "hero") : "";
        const char *cat_layout = cat_e ? json_text(cat_e, "artworkLayout") : "";
        if (strncmp(cat_cover, "https://", 8) != 0) cat_cover = "";
        if (strncmp(cat_hero, "https://", 8) != 0) cat_hero = "";
        if (cat_cover[0] || cat_hero[0]) any_art = true;

        char cover_art[96] = "", hero_art[96] = "";
        if (any_art) {
            snprintf(cover_art, sizeof cover_art, "/api/v1/art/%s/cover", emit_gid);
            snprintf(hero_art, sizeof hero_art, "/api/v1/art/%s/hero", emit_gid);
        }
        const char *cover_url = cat_cover[0] ? cat_cover : (best_icon ? best_icon : cover_art);
        const char *cover_fb = (cat_cover[0] || best_icon) ? cover_art : "";
        const char *hero_url = cat_hero[0] ? cat_hero : (best_icon ? best_icon : hero_art);
        const char *hero_fb = (cat_hero[0] || best_icon) ? hero_art : "";
        const char *layout = cat_layout[0] ? cat_layout : "ambient";
        const char *group_title = order[run_start].t->title ? order[run_start].t->title : "";

        const char *genre = cat_e ? json_text(cat_e, "genre") : "";
        const char *tagline = cat_e ? json_text(cat_e, "tagline") : "";
        const char *desc = cat_e ? json_text(cat_e, "description") : "";
        const char *pub = cat_e ? json_text(cat_e, "publisher") : "";
        const char *reldate = cat_e ? json_text(cat_e, "releaseDate") : "";
        const cJSON *ins_obj = cat_e ? cJSON_GetObjectItemCaseSensitive(cat_e, "insights") : NULL;
        const cJSON *tags_arr = cat_e ? cJSON_GetObjectItemCaseSensitive(cat_e, "tags") : NULL;
        char *ins_json = cJSON_IsObject(ins_obj) ? cJSON_PrintUnformatted(ins_obj) : NULL;
        char *tags_json = (cJSON_IsArray(tags_arr) && cJSON_GetArraySize(tags_arr) > 0)
                              ? cJSON_PrintUnformatted(tags_arr)
                              : NULL;

        for (size_t j = run_start; j < run_end; j++) {
            const CustomTitle *t = order[j].t;
            const CustomSourceMeta *m = &cs.sources[t->source_idx];
            if (sb.len > 1) sb_append(&sb, ",", 1);

            char src_tag[80];
            snprintf(src_tag, sizeof src_tag, "custom:%s", m->id);

            sb_str(&sb, "{\"id\":"); sb_json_str(&sb, t->key);
            sb_str(&sb, ",\"gameId\":"); sb_json_str(&sb, emit_gid);
            sb_str(&sb, ",\"customGameId\":"); sb_json_str(&sb, gkey);
            sb_str(&sb, ",\"titleId\":"); sb_json_str(&sb, t->title_id);
            sb_str(&sb, ",\"platform\":\"ps4\"");
            sb_str(&sb, ",\"title\":"); sb_json_str(&sb, group_title);
            sb_str(&sb, ",\"provider\":"); sb_json_str(&sb, m->name);
            sb_str(&sb, ",\"sourceId\":"); sb_json_str(&sb, src_tag);
            sb_str(&sb, ",\"customSource\":true");
            sb_str(&sb, ",\"customSourceId\":"); sb_json_str(&sb, m->id);
            sb_str(&sb, ",\"format\":\"PKG\"");
            if (t->region[0]) { sb_str(&sb, ",\"region\":"); sb_json_str(&sb, t->region); }
            sb_str(&sb, ",\"version\":"); sb_json_str(&sb, t->version);
            sb_str(&sb, ",\"filename\":\"\"");
            sb_str(&sb, ",\"cover\":"); sb_json_str(&sb, cover_url);
            if (cover_fb[0]) { sb_str(&sb, ",\"coverFallback\":"); sb_json_str(&sb, cover_fb); }
            sb_str(&sb, ",\"hero\":"); sb_json_str(&sb, hero_url);
            if (hero_fb[0]) { sb_str(&sb, ",\"heroFallback\":"); sb_json_str(&sb, hero_fb); }
            sb_str(&sb, ",\"artworkLayout\":"); sb_json_str(&sb, layout);
            if (j == run_start) {
                if (genre[0]) { sb_str(&sb, ",\"genre\":"); sb_json_str(&sb, genre); }
                if (tagline[0]) { sb_str(&sb, ",\"tagline\":"); sb_json_str(&sb, tagline); }
                if (desc[0]) { sb_str(&sb, ",\"description\":"); sb_json_str(&sb, desc); }
                if (pub[0]) { sb_str(&sb, ",\"publisher\":"); sb_json_str(&sb, pub); }
                if (reldate[0]) { sb_str(&sb, ",\"releaseDate\":"); sb_json_str(&sb, reldate); }
                if (tags_json) { sb_str(&sb, ",\"tags\":"); sb_str(&sb, tags_json); }
                if (ins_json) { sb_str(&sb, ",\"insights\":"); sb_str(&sb, ins_json); }
            }
            sb_str(&sb, ",\"consoleVerified\":false,\"directAvailable\":false");
            char nums[128];
            snprintf(nums, sizeof nums, ",\"sizeBytes\":%lld,\"customReleaseCount\":%u}",
                     (long long)t->size_bytes, (unsigned)t->release_count);
            sb_str(&sb, nums);
        }
        free(ins_json);
        free(tags_json);
        run_start = run_end;
    }

    pthread_mutex_unlock(&cs.mutex);
    pthread_mutex_unlock(&orbit.mutex);
    free(order);
    free(by_tid);
    free(by_title);
    free(refs);

    sb_append(&sb, "]", 1);
    if (!sb.data) return NULL;
    if (length) *length = sb.len;
    return sb.data;
}

typedef struct {
    CustomSourceMeta src;
    CustomTitle title;
} VariantCopy;

typedef struct {
    cJSON *obj;
    char tid[16];
    char src_id[64];
    char group_id[64];
    int kind_rank;
    int group_ord;
    int mode_rank;
    int orig_idx;
} OptSortItem;

typedef struct {
    OptSortItem *items;
    size_t count, cap;
} OptVec;

static int option_kind_rank(const cJSON *o) {
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(o, "languagePatch"))) return 3;
    const char *k = json_text(o, "packageKind");
    if (!strcasecmp(k, "base") || !strcasecmp(k, "game")) return 0;
    if (!strcasecmp(k, "update") || !strcasecmp(k, "patch")) return 1;
    if (!strcasecmp(k, "backport")) return 2;
    if (!strcasecmp(k, "dlc") || !strcasecmp(k, "addon")) return 4;
    return 5;
}

static int option_mode_rank(const cJSON *o) {
    const char *m = json_text(o, "downloadMode");
    if (!strcmp(m, "direct")) return 0;
    if (!strcmp(m, "provider")) {
        const char *s = json_text(o, "sourceId");
        if (!strcmp(s, "vikingfile")) return 1;
        if (!strcmp(s, "akirabox")) return 2;
        if (!strcmp(s, "1fichier")) return 3;
        if (!strcmp(s, "datanodes")) return 4;
        return 5;
    }
    return 6;
}

static void opt_vec_push(OptVec *v, cJSON *o) {
    if (!o) return;
    if (v->count >= v->cap) {
        size_t next = v->cap ? v->cap * 2 : 32;
        OptSortItem *p = realloc(v->items, next * sizeof *p);
        if (!p) { cJSON_Delete(o); return; }
        v->items = p;
        v->cap = next;
    }
    OptSortItem *it = &v->items[v->count];
    memset(it, 0, sizeof *it);
    it->obj = o;
    copy_text(it->tid, sizeof it->tid, json_text(o, "titleId"));
    copy_text(it->src_id, sizeof it->src_id, json_text(o, "customSourceId"));
    copy_text(it->group_id, sizeof it->group_id, json_text(o, "groupId"));
    it->kind_rank = option_kind_rank(o);
    it->mode_rank = option_mode_rank(o);
    it->orig_idx = (int)v->count;
    it->group_ord = it->orig_idx;
    /* Preserve first-seen order for groups within the same (CUSA, source, groupId). */
    for (size_t i = 0; i < v->count; i++) {
        if (!strcmp(v->items[i].tid, it->tid) &&
            !strcmp(v->items[i].src_id, it->src_id) &&
            !strcmp(v->items[i].group_id, it->group_id)) {
            it->group_ord = v->items[i].group_ord;
            break;
        }
    }
    v->count++;
}

static int cmp_opt_sort(const void *pa, const void *pb) {
    const OptSortItem *a = pa, *b = pb;
    int a_empty = a->tid[0] == 0 ? 1 : 0;
    int b_empty = b->tid[0] == 0 ? 1 : 0;
    if (a_empty != b_empty) return a_empty - b_empty;
    int c = strcmp(a->tid, b->tid);
    if (c != 0) return c;
    c = strcmp(a->src_id, b->src_id);
    if (c != 0) return c;
    if (a->kind_rank != b->kind_rank) return a->kind_rank - b->kind_rank;
    if (a->group_ord != b->group_ord) return a->group_ord - b->group_ord;
    if (a->mode_rank != b->mode_rank) return a->mode_rank - b->mode_rank;
    return a->orig_idx - b->orig_idx;
}

cJSON *custom_sources_game_json(const char *game_id, char *error, size_t cap) {
    if (!custom_sources_is_id(game_id)) {
        copy_text(error, cap, "Unknown custom source game.");
        return NULL;
    }
    enum { MAX_MERGED_VARIANTS = 32 };
    VariantCopy *variants = calloc(MAX_MERGED_VARIANTS, sizeof *variants);
    if (!variants) {
        copy_text(error, cap, "Out of memory.");
        return NULL;
    }
    size_t vcount = 0;
    char target_group[24] = "";

    pthread_mutex_lock(&cs.mutex);
    for (size_t i = 0; i < cs.title_count; i++) {
        const CustomTitle *t = &cs.titles[i];
        if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
        if (!strcmp(t->group_key, game_id) || !strcmp(t->key, game_id)) {
            copy_text(target_group, sizeof target_group, t->group_key);
            break;
        }
    }
    if (target_group[0]) {
        for (size_t i = 0; i < cs.title_count && vcount < MAX_MERGED_VARIANTS; i++) {
            const CustomTitle *t = &cs.titles[i];
            if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
            if (strcmp(t->group_key, target_group) != 0) continue;
            variants[vcount].src = cs.sources[t->source_idx];
            variants[vcount].title = *t;
            variants[vcount].title.title = xstrdup(t->title);
            variants[vcount].title.icon = xstrdup(t->icon);
            variants[vcount].title.packages_file = xstrdup(t->packages_file);
            variants[vcount].title.raw_key = xstrdup(t->raw_key);
            vcount++;
        }
    }
    int dir_fd = vcount && cs.dir_fd >= 0 ? dup(cs.dir_fd) : -1;
    pthread_mutex_unlock(&cs.mutex);

    if (!vcount) {
        free(variants);
        copy_text(error, cap, "Custom game is unavailable because its source was removed or disabled.");
        return NULL;
    }
    if (dir_fd < 0) {
        for (size_t v = 0; v < vcount; v++) title_free(&variants[v].title);
        free(variants);
        copy_text(error, cap, "Custom source files cannot be read.");
        return NULL;
    }

    OptVec opts = {0};
    char last_fk[40] = "", last_shard[128] = "";
    cJSON *last_root = NULL;
    bool opened_any = false;

    for (size_t v = 0; v < vcount; v++) {
        const CustomSourceMeta *src = &variants[v].src;
        const CustomTitle *title = &variants[v].title;
        if (!strcmp(src->kind, "gssource")) {
            const char *target = title->packages_file && *title->packages_file ? title->packages_file : "catalog.json";
            if (!last_root || strcmp(last_fk, src->file_key) != 0 || strcmp(last_shard, target) != 0) {
                cJSON_Delete(last_root);
                last_root = NULL;
                last_fk[0] = 0;
                last_shard[0] = 0;
                char bin_name[64];
                snprintf(bin_name, sizeof bin_name, "%s.bin", src->file_key);
                int bin_fd = openat(dir_fd, bin_name, O_RDONLY | O_NOFOLLOW);
                if (bin_fd >= 0) {
                    opened_any = true;
                    size_t slen = 0;
                    unsigned char *shard = zip_read_entry_fd(bin_fd, target, CUSTOM_SOURCE_SHARD_MAX, &slen);
                    close(bin_fd);
                    if (shard) {
                        last_root = cJSON_ParseWithLength((const char *)shard, slen);
                        free(shard);
                        if (last_root) {
                            copy_text(last_fk, sizeof last_fk, src->file_key);
                            copy_text(last_shard, sizeof last_shard, target);
                        }
                    }
                }
            } else {
                opened_any = true;
            }
            if (last_root) {
                const cJSON *arr = lookup_package_array(last_root, title);
                const cJSON *pkg = NULL;
                int idx = 0;
                pthread_mutex_lock(&cs.mutex);
                cJSON_ArrayForEach(pkg, arr) {
                    cJSON *opt = option_json_and_cache(src, title, pkg, idx++, "", "", "");
                    if (opt) opt_vec_push(&opts, opt);
                }
                pthread_mutex_unlock(&cs.mutex);
            }
        } else {
            char bin_name[64];
            snprintf(bin_name, sizeof bin_name, "%s.bin", src->file_key);
            int bin_fd = openat(dir_fd, bin_name, O_RDONLY | O_NOFOLLOW);
            if (bin_fd >= 0) {
                opened_any = true;
                size_t flen = 0;
                unsigned char *raw = read_fd_bounded(bin_fd, CUSTOM_SOURCE_MAX_BYTES, &flen);
                close(bin_fd);
                if (raw) {
                    cJSON *root = cJSON_ParseWithLength((const char *)raw, flen);
                    free(raw);
                    bool single = false;
                    const cJSON *arr = find_json_items_array(root, &single);
                    int count = !arr ? 0 : single ? 1 : cJSON_GetArraySize(arr);
                    int opt_idx = 0;
                    pthread_mutex_lock(&cs.mutex);
                    for (int i = 0; i < count; i++) {
                        const cJSON *item = single ? arr : cJSON_GetArrayItem(arr, i);
                        if (!cJSON_IsObject(item)) continue;
                        char gkey[256] = "";
                        canonical_json_group_key(item, gkey, sizeof gkey);
                        if (!title->raw_key || strcmp(gkey, title->raw_key) != 0) continue;

                        static const char *const ver_keys[] = {"version", "ver", "appVersion", "updateVersion"};
                        static const char *const kind_keys[] = {"kind", "type", "category"};
                        const char *fkind = json_str_any(item, kind_keys, 3);
                        const char *fver = json_str_any(item, ver_keys, 4);
                        const char *fpw = json_text(item, "archivePassword");
                        const cJSON *nested = cJSON_GetObjectItemCaseSensitive(item, "packages");
                        if (!cJSON_IsArray(nested)) nested = cJSON_GetObjectItemCaseSensitive(item, "releases");
                        if (cJSON_IsArray(nested)) {
                            const cJSON *sub = NULL;
                            cJSON_ArrayForEach(sub, nested) {
                                cJSON *opt = option_json_and_cache(src, title, sub, opt_idx++, fkind, fver, fpw);
                                if (opt) opt_vec_push(&opts, opt);
                            }
                        } else {
                            cJSON *opt = option_json_and_cache(src, title, item, opt_idx++, fkind, fver, fpw);
                            if (opt) opt_vec_push(&opts, opt);
                        }
                    }
                    pthread_mutex_unlock(&cs.mutex);
                    cJSON_Delete(root);
                }
            }
        }
    }
    cJSON_Delete(last_root);
    close(dir_fd);

    if (!opened_any) {
        for (size_t i = 0; i < opts.count; i++) cJSON_Delete(opts.items[i].obj);
        free(opts.items);
        for (size_t v = 0; v < vcount; v++) title_free(&variants[v].title);
        free(variants);
        copy_text(error, cap, "Cached source file missing. Refresh or re-import the source.");
        return NULL;
    }

    if (opts.count > 1) qsort(opts.items, opts.count, sizeof *opts.items, cmp_opt_sort);
    cJSON *options = cJSON_CreateArray();
    for (size_t i = 0; i < opts.count; i++)
        cJSON_AddItemToArray(options, opts.items[i].obj);
    free(opts.items);

    const VariantCopy *primary = &variants[0];
    for (size_t v = 0; v < vcount; v++) {
        if (variants[v].title.title_id[0]) { primary = &variants[v]; break; }
    }

    cJSON *res = cJSON_CreateObject();
    cJSON_AddStringToObject(res, "id", game_id);
    cJSON_AddStringToObject(res, "title", primary->title.title ? primary->title.title : "");
    cJSON_AddStringToObject(res, "titleId", primary->title.title_id);
    cJSON_AddStringToObject(res, "region", primary->title.region);
    cJSON_AddStringToObject(res, "sourceId", primary->src.id);
    cJSON_AddStringToObject(res, "sourceName", primary->src.name);
    cJSON_AddItemToObject(res, "releases", options);
    for (size_t v = 0; v < vcount; v++) title_free(&variants[v].title);
    free(variants);
    return res;
}

cJSON *custom_sources_download_status(void) {
    pthread_mutex_lock(&cs.dl.lock);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "state", cs.dl.state);
    cJSON_AddStringToObject(o, "message", cs.dl.message);
    cJSON_AddStringToObject(o, "releaseId", cs.dl.release_id);
    cJSON_AddStringToObject(o, "jobId", cs.dl.job_id);
    pthread_mutex_unlock(&cs.dl.lock);
    return o;
}

int custom_sources_download_request(const cJSON *input, cJSON **direct_reply, char *error, size_t cap) {
    if (direct_reply) *direct_reply = NULL;
    const char *rid = json_text(input, "releaseId");
    const char *gid = json_text(input, "gameId");
    const char *sid = json_text(input, "storageId");
    const char *delivery = json_text(input, "delivery");
    if (!custom_sources_is_id(rid)) {
        copy_text(error, cap, "Expected custom source releaseId.");
        return 400;
    }

    pthread_mutex_lock(&cs.mutex);
    Release *cached = cache_find_locked(rid);
    pthread_mutex_unlock(&cs.mutex);
    if (!cached && custom_sources_is_id(gid)) {
        char dummy[128];
        cJSON *loaded = custom_sources_game_json(gid, dummy, sizeof dummy);
        cJSON_Delete(loaded);
        pthread_mutex_lock(&cs.mutex);
        cached = cache_find_locked(rid);
        pthread_mutex_unlock(&cs.mutex);
    }
    if (!cached) {
        copy_text(error, cap, "Open the custom game page again before starting this download.");
        return 404;
    }

    pthread_mutex_lock(&cs.mutex);
    Release rel = *cached;
    pthread_mutex_unlock(&cs.mutex);

    if (!strcmp(delivery, "torbox") || (!strcmp(rel.source, "archive") && rel.size > 0 && rel.filename[0])) {
        pthread_mutex_lock(&orbit.mutex);
        Job *j = NULL;
        int code = job_create_delivery_locked(rid, sid, *delivery ? delivery : "direct", error, cap, &j);
        if (code == 201 && j && direct_reply) {
            *direct_reply = cJSON_CreateObject();
            cJSON_AddStringToObject(*direct_reply, "id", j->id);
        }
        pthread_mutex_unlock(&orbit.mutex);
        return code;
    }

    if (strcmp(rel.source, "custom") != 0 && strcmp(rel.source, "archive") != 0) {
        copy_text(error, cap, "Use Open on PS4 or TorBox to download from this file host.");
        return 409;
    }

    Storage drives[ORBIT_MAX_STORAGE];
    size_t dcnt = storage_list(drives);
    Storage drive = {0};
    bool have_drive = false;
    for (size_t i = 0; i < dcnt; i++)
        if (!strcmp(drives[i].id, sid)) { drive = drives[i]; have_drive = true; break; }
    if (!have_drive) {
        copy_text(error, cap, "Reconnect the selected drive first.");
        return 409;
    }

    const cJSON *auto_inst = cJSON_GetObjectItemCaseSensitive(input, "autoInstall");
    pthread_mutex_lock(&cs.dl.lock);
    if (!cs.dl_started || cs.stop) {
        pthread_mutex_unlock(&cs.dl.lock);
        copy_text(error, cap, "Custom download worker is unavailable.");
        return 503;
    }
    if (cs.dl.pending || !strcmp(cs.dl.state, "checking")) {
        pthread_mutex_unlock(&cs.dl.lock);
        copy_text(error, cap, "Checking another download link. Try again in a moment.");
        return 409;
    }
    cs.dl.release = rel;
    cs.dl.drive = drive;
    cs.dl.has_auto_install = cJSON_IsBool(auto_inst);
    cs.dl.auto_install = cJSON_IsTrue(auto_inst);
    copy_text(cs.dl.release_id, sizeof cs.dl.release_id, rid);
    cs.dl.job_id[0] = 0;
    copy_text(cs.dl.state, sizeof cs.dl.state, "checking");
    copy_text(cs.dl.message, sizeof cs.dl.message, "Checking the download link…");
    cs.dl.pending = true;
    pthread_cond_signal(&cs.dl.wake);
    pthread_mutex_unlock(&cs.dl.lock);
    return 202;
}

Release *custom_sources_release_find(const char *id) {
    if (!custom_sources_is_id(id)) return NULL;
    pthread_mutex_lock(&cs.mutex);
    Release *r = cache_find_locked(id);
    pthread_mutex_unlock(&cs.mutex);
    return r;
}

bool custom_sources_release_enabled_locked(const Release *r) {
    if (!r) return false;
    if (!r->custom_source_id[0]) return true;
    pthread_mutex_lock(&cs.mutex);
    bool enabled = false;
    for (size_t i = 0; i < cs.source_count; i++)
        if (!strcmp(cs.sources[i].id, r->custom_source_id)) { enabled = cs.sources[i].enabled; break; }
    pthread_mutex_unlock(&cs.mutex);
    return enabled;
}

static void push_unique_art_str(char *arr, size_t *count, size_t max_items,
                                size_t stride, const char *val) {
    if (!val || !*val || *count >= max_items || strlen(val) >= stride) return;
    for (size_t i = 0; i < *count; i++)
        if (!strcmp(arr + i * stride, val)) return;
    copy_text(arr + (*count) * stride, stride, val);
    (*count)++;
}

bool custom_sources_art_url(const char *game_id, char *out, size_t cap) {
    out[0] = 0;
    if (!custom_sources_is_id(game_id)) return false;
    pthread_mutex_lock(&cs.mutex);
    const char *target_group = NULL;
    for (size_t i = 0; i < cs.title_count; i++) {
        const CustomTitle *t = &cs.titles[i];
        if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
        if (!strcmp(t->group_key, game_id) || !strcmp(t->key, game_id)) {
            target_group = t->group_key;
            break;
        }
    }
    bool found = false;
    if (target_group) {
        for (size_t i = 0; i < cs.title_count; i++) {
            const CustomTitle *t = &cs.titles[i];
            if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
            if (strcmp(t->group_key, target_group) != 0 || !t->icon || !t->icon[0]) continue;
            if (strlen(t->icon) < cap) {
                copy_text(out, cap, t->icon);
                found = true;
                break;
            }
        }
    }
    pthread_mutex_unlock(&cs.mutex);
    return found;
}

bool custom_sources_art_info(const char *game_id, CustomArtInfo *out) {
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!custom_sources_is_id(game_id)) return false;
    pthread_mutex_lock(&cs.mutex);
    const char *target_group = NULL;
    for (size_t i = 0; i < cs.title_count; i++) {
        const CustomTitle *t = &cs.titles[i];
        if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
        if (!strcmp(t->group_key, game_id) || !strcmp(t->key, game_id)) {
            target_group = t->group_key;
            break;
        }
    }
    if (!target_group) {
        pthread_mutex_unlock(&cs.mutex);
        return false;
    }
    for (size_t i = 0; i < cs.title_count; i++) {
        const CustomTitle *t = &cs.titles[i];
        if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
        if (strcmp(t->group_key, target_group) != 0) continue;
        if (!out->title[0] && t->title && t->title[0])
            copy_text(out->title, sizeof out->title, t->title);
        if (t->icon && t->icon[0])
            push_unique_art_str(&out->icons[0][0], &out->icon_count, CUSTOM_ART_MAX_CANDIDATES,
                                sizeof out->icons[0], t->icon);
        if (t->title_id[0])
            push_unique_art_str(&out->title_ids[0][0], &out->title_id_count, CUSTOM_ART_MAX_CANDIDATES,
                                sizeof out->title_ids[0], t->title_id);
    }
    if (out->icon_count < CUSTOM_ART_MAX_CANDIDATES && out->title_id_count > 0) {
        for (size_t i = 0; i < cs.title_count && out->icon_count < CUSTOM_ART_MAX_CANDIDATES; i++) {
            const CustomTitle *t = &cs.titles[i];
            if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
            if (!t->icon || !t->icon[0] || !t->title_id[0]) continue;
            for (size_t k = 0; k < out->title_id_count; k++) {
                if (!strcmp(t->title_id, out->title_ids[k])) {
                    push_unique_art_str(&out->icons[0][0], &out->icon_count, CUSTOM_ART_MAX_CANDIDATES,
                                        sizeof out->icons[0], t->icon);
                    break;
                }
            }
        }
    }
    pthread_mutex_unlock(&cs.mutex);
    return true;
}

static bool valid_ps4_content_id(const char *s) {
    if (!s || strlen(s) != 36) return false;
    if (!isupper((unsigned char)s[0]) || !isupper((unsigned char)s[1])) return false;
    for (int i = 2; i < 6; i++)
        if (!isdigit((unsigned char)s[i])) return false;
    if (s[6] != '-' || strncmp(s + 7, "CUSA", 4) != 0) return false;
    for (int i = 11; i < 16; i++)
        if (!isdigit((unsigned char)s[i])) return false;
    if (s[16] != '_' || !isdigit((unsigned char)s[17]) || !isdigit((unsigned char)s[18]) || s[19] != '-')
        return false;
    for (int i = 20; i < 36; i++)
        if (!isalnum((unsigned char)s[i])) return false;
    return true;
}

static void json_lang_field(const cJSON *o, const char *const *keys, size_t count, char *out, size_t cap) {
    if (!o || !cap || out[0]) return;
    for (size_t i = 0; i < count; i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, keys[i]);
        if (cJSON_IsString(v) && v->valuestring && *v->valuestring) {
            copy_text(out, cap, v->valuestring);
            return;
        }
        if (cJSON_IsArray(v) && cJSON_GetArraySize(v) > 0) {
            size_t pos = 0;
            const cJSON *it = NULL;
            cJSON_ArrayForEach(it, v) {
                if (!cJSON_IsString(it) || !it->valuestring || !*it->valuestring) continue;
                int n = snprintf(out + pos, cap - pos, "%s%s", pos ? ", " : "", it->valuestring);
                if (n < 0 || (size_t)n >= cap - pos) break;
                pos += (size_t)n;
            }
            if (out[0]) return;
        }
    }
}

static bool has_word_nocase(const char *hay, const char *word) {
    if (!hay || !*hay || !word || !*word) return false;
    size_t wl = strlen(word);
    for (const char *p = hay; *p; p++) {
        if (!strncasecmp(p, word, wl)) {
            bool left_ok = (p == hay) || !isalpha((unsigned char)p[-1]);
            bool right_ok = !isalpha((unsigned char)p[wl]);
            if (left_ok && right_ok) return true;
        }
    }
    return false;
}

static void push_lang_patch(CustomLanguageHint *out, const char *raw) {
    if (!raw || !*raw || out->patch_count >= CUSTOM_LANG_MAX_PATCHES) return;
    char clean[96] = "";
    size_t used = 0;
    for (const unsigned char *p = (const unsigned char *)raw; *p && used + 1 < sizeof clean; ) {
        /* Stop before " · ~123 MB" size tail or arrow glyph U+21DB (E2 87 9B). */
        if (p[0] == 0xE2 && p[1] == 0x87 && p[2] == 0x9B) { p += 3; continue; }
        if (p[0] == 0xC2 && p[1] == 0xA0) {
            if (used && clean[used - 1] != ' ') clean[used++] = ' ';
            p += 2;
            continue;
        }
        if (p[0] == 0xC2 && p[1] == 0xB7 && p[2] == ' ' && p[3] == '~') break;
        if (*p == '\r' || *p == '\n' || *p == '\t') {
            if (used && clean[used - 1] != ' ') clean[used++] = ' ';
            p++;
            continue;
        }
        if (*p == ' ' && (!used || clean[used - 1] == ' ')) { p++; continue; }
        clean[used++] = (char)*p++;
    }
    while (used && (clean[used - 1] == ' ' || clean[used - 1] == '-')) used--;
    /* Strip trailing middle dot " ·" if size suffix was trimmed. */
    if (used >= 2 && (unsigned char)clean[used - 2] == 0xC2 && (unsigned char)clean[used - 1] == 0xB7) {
        used -= 2;
        while (used && clean[used - 1] == ' ') used--;
    }
    clean[used] = 0;
    if (!used) return;
    for (size_t i = 0; i < out->patch_count; i++)
        if (!strcasecmp(out->patches[i], clean)) return;
    copy_text(out->patches[out->patch_count++], sizeof out->patches[0], clean);
}

static bool text_mentions_lang_patch(const char *s) {
    if (!s || !*s) return false;
    static const char *const langs[] = {
        "arabic", "arab", "french", "francais", "turkish", "russian", "spanish",
        "espanol", "portuguese", "german", "italian", "polish", "english",
        "japanese", "korean", "chinese", "persian", "farsi", "ukrainian",
        "vietnamese", "indonesian", "thai", "czech", "hungarian", "greek", "dutch"
    };
    static const char *const markers[] = {
        "patch", "pack", "sub", "subs", "subtitle", "subtitles", "dub", "engdub",
        "trad", "translation", "translated", "voice", "audio", "lang", "language", "mod"
    };
    bool has_lang = false;
    for (size_t i = 0; i < sizeof langs / sizeof langs[0]; i++) {
        if (has_word_nocase(s, langs[i])) { has_lang = true; break; }
    }
    if (!has_lang) return false;
    for (size_t i = 0; i < sizeof markers / sizeof markers[0]; i++) {
        if (has_word_nocase(s, markers[i])) return true;
    }
    return false;
}

static void inspect_pkg_for_lang(const cJSON *pkg, CustomLanguageHint *out) {
    if (!cJSON_IsObject(pkg)) return;
    const char *cid = json_text(pkg, "contentId");
    if (!out->content_id[0] && valid_ps4_content_id(cid))
        copy_text(out->content_id, sizeof out->content_id, cid);

    const char *spu = json_text(pkg, "sourcePageUrl");
    if (*spu && !strncmp(spu, "https://", 8) && !out->source_page_url[0]) {
        char norm[1024] = "";
        normalize_url_text(spu, norm, sizeof norm);
        copy_text(out->source_page_url, sizeof out->source_page_url, norm);
    }

    static const char *const voice_keys[] = {"voice", "audio", "spokenLanguages", "voiceLanguages"};
    static const char *const sub_keys[] = {"subtitles", "screenLanguages", "textLanguages", "subs"};
    static const char *const lang_keys[] = {"languages", "language"};
    json_lang_field(pkg, voice_keys, 4, out->voice, sizeof out->voice);
    json_lang_field(pkg, sub_keys, 4, out->subtitles, sizeof out->subtitles);
    json_lang_field(pkg, lang_keys, 2, out->languages, sizeof out->languages);

    const char *label = json_text(pkg, "label");
    const char *name = json_text(pkg, "name");
    if (!*name) name = json_text(pkg, "filename");
    if (*label && text_mentions_lang_patch(label))
        push_lang_patch(out, label);
    else if (*name && text_mentions_lang_patch(name))
        push_lang_patch(out, *label ? label : name);
}

static void scan_title_packages_for_lang(int dir_fd, const CustomSourceMeta *src,
                                         const CustomTitle *title, CustomLanguageHint *out) {
    char bin_name[64];
    snprintf(bin_name, sizeof bin_name, "%s.bin", src->file_key);
    int bin_fd = openat(dir_fd, bin_name, O_RDONLY | O_NOFOLLOW);
    if (bin_fd < 0) return;

    if (!strcmp(src->kind, "gssource")) {
        const char *target = title->packages_file && *title->packages_file ? title->packages_file : "catalog.json";
        size_t slen = 0;
        unsigned char *shard = zip_read_entry_fd(bin_fd, target, CUSTOM_SOURCE_SHARD_MAX, &slen);
        if (shard) {
            cJSON *root = cJSON_ParseWithLength((const char *)shard, slen);
            free(shard);
            const cJSON *arr = lookup_package_array(root, title);
            const cJSON *pkg = NULL;
            cJSON_ArrayForEach(pkg, arr) inspect_pkg_for_lang(pkg, out);
            cJSON_Delete(root);
        }
    } else {
        size_t flen = 0;
        unsigned char *raw = read_fd_bounded(bin_fd, CUSTOM_SOURCE_MAX_BYTES, &flen);
        if (raw) {
            cJSON *root = cJSON_ParseWithLength((const char *)raw, flen);
            free(raw);
            bool single = false;
            const cJSON *arr = find_json_items_array(root, &single);
            int count = !arr ? 0 : single ? 1 : cJSON_GetArraySize(arr);
            for (int i = 0; i < count; i++) {
                const cJSON *item = single ? arr : cJSON_GetArrayItem(arr, i);
                if (!cJSON_IsObject(item)) continue;
                char gkey[256] = "";
                canonical_json_group_key(item, gkey, sizeof gkey);
                if (!title->raw_key || strcmp(gkey, title->raw_key) != 0) continue;
                inspect_pkg_for_lang(item, out);
                const cJSON *nested = cJSON_GetObjectItemCaseSensitive(item, "packages");
                if (!cJSON_IsArray(nested)) nested = cJSON_GetObjectItemCaseSensitive(item, "releases");
                const cJSON *sub = NULL;
                cJSON_ArrayForEach(sub, nested) inspect_pkg_for_lang(sub, out);
            }
            cJSON_Delete(root);
        }
    }
    close(bin_fd);
}

static void clone_variant_locked(const CustomTitle *t, VariantCopy *dst) {
    dst->src = cs.sources[t->source_idx];
    dst->title = *t;
    dst->title.title = xstrdup(t->title);
    dst->title.icon = xstrdup(t->icon);
    dst->title.packages_file = xstrdup(t->packages_file);
    dst->title.raw_key = xstrdup(t->raw_key);
}

bool custom_sources_language_info(const char *game_id, const char *filter_title_id,
                                  CustomLanguageHint *out) {
    memset(out, 0, sizeof *out);
    if (!custom_sources_is_id(game_id)) return false;

    enum { MAX_LANG_VARIANTS = 16 };
    VariantCopy *variants = calloc(MAX_LANG_VARIANTS, sizeof *variants);
    if (!variants) return false;
    size_t vcount = 0;

    pthread_mutex_lock(&cs.mutex);
    bool matched_group = false;
    ssize_t key_match = -1;
    char target_group[24] = "";
    for (size_t i = 0; i < cs.title_count; i++) {
        const CustomTitle *t = &cs.titles[i];
        if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
        if (!strcmp(t->group_key, game_id)) {
            matched_group = true;
            copy_text(target_group, sizeof target_group, t->group_key);
            break;
        }
        if (key_match < 0 && !strcmp(t->key, game_id)) {
            key_match = (ssize_t)i;
            copy_text(target_group, sizeof target_group, t->group_key);
        }
    }
    if (!target_group[0]) {
        pthread_mutex_unlock(&cs.mutex);
        free(variants);
        return false;
    }

    char want_tid[16] = "";
    if (filter_title_id && *filter_title_id) {
        copy_text(want_tid, sizeof want_tid, filter_title_id);
        for (size_t i = 0; i < cs.title_count && vcount < MAX_LANG_VARIANTS; i++) {
            const CustomTitle *t = &cs.titles[i];
            if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
            if (strcmp(t->group_key, target_group) != 0) continue;
            if (!strcasecmp(t->title_id, want_tid))
                clone_variant_locked(t, &variants[vcount++]);
        }
        if (!vcount) {
            for (size_t i = 0; i < cs.title_count; i++) {
                const CustomTitle *t = &cs.titles[i];
                if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
                if (strcmp(t->group_key, target_group) != 0) continue;
                clone_variant_locked(t, &variants[vcount++]);
                break;
            }
        }
    } else if (!matched_group && key_match >= 0) {
        /* Legacy single-entry ID lookup: keep exact single-source behavior. */
        clone_variant_locked(&cs.titles[key_match], &variants[vcount++]);
    } else {
        /* Merged gameId without explicit titleId: pick first enabled variant with a titleId. */
        for (size_t i = 0; i < cs.title_count; i++) {
            const CustomTitle *t = &cs.titles[i];
            if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
            if (strcmp(t->group_key, target_group) != 0 || !t->title_id[0]) continue;
            copy_text(want_tid, sizeof want_tid, t->title_id);
            break;
        }
        for (size_t i = 0; i < cs.title_count && vcount < MAX_LANG_VARIANTS; i++) {
            const CustomTitle *t = &cs.titles[i];
            if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
            if (strcmp(t->group_key, target_group) != 0) continue;
            if (!want_tid[0] || !strcasecmp(t->title_id, want_tid))
                clone_variant_locked(t, &variants[vcount++]);
        }
    }

    int dir_fd = cs.dir_fd >= 0 ? dup(cs.dir_fd) : -1;
    pthread_mutex_unlock(&cs.mutex);

    if (!vcount) {
        if (dir_fd >= 0) close(dir_fd);
        free(variants);
        return false;
    }

    copy_text(out->title_id, sizeof out->title_id, variants[0].title.title_id);
    copy_text(out->region, sizeof out->region, variants[0].title.region);
    if (dir_fd >= 0) {
        for (size_t v = 0; v < vcount; v++)
            scan_title_packages_for_lang(dir_fd, &variants[v].src, &variants[v].title, out);
        close(dir_fd);
    }
    for (size_t v = 0; v < vcount; v++) title_free(&variants[v].title);
    free(variants);
    return true;
}

bool custom_sources_language_enrich_by_tid(const char *title_id, CustomLanguageHint *out) {
    if (!title_id || !*title_id || !out) return false;
    enum { MAX_TID_VARIANTS = 16 };
    VariantCopy *variants = calloc(MAX_TID_VARIANTS, sizeof *variants);
    if (!variants) return false;
    size_t vcount = 0;

    pthread_mutex_lock(&cs.mutex);
    for (size_t i = 0; i < cs.title_count && vcount < MAX_TID_VARIANTS; i++) {
        const CustomTitle *t = &cs.titles[i];
        if (t->source_idx >= cs.source_count || !cs.sources[t->source_idx].enabled) continue;
        if (!strcasecmp(t->title_id, title_id))
            clone_variant_locked(t, &variants[vcount++]);
    }
    int dir_fd = vcount && cs.dir_fd >= 0 ? dup(cs.dir_fd) : -1;
    pthread_mutex_unlock(&cs.mutex);

    if (!vcount) {
        if (dir_fd >= 0) close(dir_fd);
        free(variants);
        return false;
    }
    if (!out->title_id[0]) copy_text(out->title_id, sizeof out->title_id, variants[0].title.title_id);
    if (!out->region[0]) copy_text(out->region, sizeof out->region, variants[0].title.region);
    if (dir_fd >= 0) {
        for (size_t v = 0; v < vcount; v++)
            scan_title_packages_for_lang(dir_fd, &variants[v].src, &variants[v].title, out);
        close(dir_fd);
    }
    for (size_t v = 0; v < vcount; v++) title_free(&variants[v].title);
    free(variants);
    return true;
}

bool custom_sources_is_id(const char *id) {
    return id && !strncmp(id, "cs-", 3) && strlen(id) == 19 &&
           strspn(id + 3, "0123456789abcdef") == 16;
}
