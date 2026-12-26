/* On-demand game language lookup (Voice / Subtitles / Fan language patches).
 *
 * Resolution order (all network requests run off the single HTTP thread on a
 * dedicated worker, with a bounded disk cache under state/lang-cache/):
 *   1. Offline .gssource metadata (explicit voice/subtitles/languages fields +
 *      detected unofficial language patch options like "Arabic Patch").
 *   2. Sony PlayStation Store fallback (contentId from .gssource or resolved
 *      from orbispatches.com/<CUSA>): parses Voice & Screen Languages.
 */
#include "game_languages.h"
#include "custom_sources.h"
#include "https.h"
#include "links.h"
#include "provider_network.h"
#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LANG_CACHE_MAX 128
#define LANG_QUEUE_MAX 64
#define LANG_TTL_FOUND (14 * 24 * 3600)
#define LANG_TTL_MISS (6 * 3600)
#define LANG_MAX_PAGE_BYTES (1536U * 1024U)

typedef enum { LANG_EMPTY, LANG_PENDING, LANG_DONE } LangState;

typedef struct {
    char game_id[64];
    char filter_title_id[16];
    char cache_key[17];
    LangState state;
    CustomLanguageHint hint;
    char voice[512];
    char subtitles[512];
    char languages[512];
    char source[24];
    char source_label[64];
    time_t checked_at;
    time_t used_at;
} LangEntry;

static struct {
    pthread_mutex_t mutex;
    pthread_cond_t wake;
    pthread_t thread;
    bool started, stop;
    int dir_fd;
    LangEntry entries[LANG_CACHE_MAX];
    size_t queue[LANG_QUEUE_MAX];
    size_t queued;
} lang = {
    .mutex = PTHREAD_MUTEX_INITIALIZER,
    .wake = PTHREAD_COND_INITIALIZER,
    .dir_fd = -1,
};

static bool lang_id_valid(const char *id) {
    if (!id || !*id) return false;
    size_t n = strlen(id);
    if (n > 63 || !strcmp(id, ".") || !strcmp(id, "..")) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!isalnum(c) && c != '-' && c != '_' && c != '.') return false;
    }
    return true;
}

static bool lang_tid_valid(const char *tid) {
    if (!tid || !*tid) return true;
    size_t n = strlen(tid);
    if (n >= 16) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)tid[i];
        if (!isalnum(c) && c != '-' && c != '_') return false;
    }
    return true;
}

static bool is_cusa_id(const char *tid) {
    if (!tid || strlen(tid) != 9 || strncmp(tid, "CUSA", 4) != 0) return false;
    for (size_t i = 4; i < 9; i++)
        if (!isdigit((unsigned char)tid[i])) return false;
    return true;
}

static const char *strcasestr_local(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return NULL;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++)
        if (!strncasecmp(p, needle, nl)) return p;
    return NULL;
}

static void short_hash16(const char *s, char out[17]) {
    unsigned char d[EVP_MAX_MD_SIZE];
    unsigned n = 0;
    if (EVP_Digest(s ? s : "", s ? strlen(s) : 0, d, &n, EVP_sha256(), NULL) && n >= 8) {
        for (int i = 0; i < 8; i++) snprintf(out + 2 * i, 3, "%02x", d[i]);
    } else {
        copy_text(out, 17, "0000000000000000");
    }
}

/* ---- Disk cache under state/lang-cache/ ---- */

static int ensure_lang_dir_locked(void) {
    if (lang.dir_fd >= 0) return 0;
    if (orbit.state_fd < 0) return -1;
    if (mkdirat(orbit.state_fd, "lang-cache", 0755) && errno != EEXIST) return -1;
    lang.dir_fd = openat(orbit.state_fd, "lang-cache", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    return lang.dir_fd >= 0 ? 0 : -1;
}

static bool lang_disk_load(int dir_fd, const char *key, LangEntry *dst) {
    if (dir_fd < 0 || !key || !*key) return false;
    char fname[32];
    snprintf(fname, sizeof fname, "%s.json", key);
    int fd = openat(dir_fd, fname, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 16384) {
        close(fd);
        return false;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) { close(fd); return false; }
    size_t got = 0, need = (size_t)st.st_size;
    while (got < need) {
        ssize_t r = read(fd, buf + got, need - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { free(buf); close(fd); return false; }
        got += (size_t)r;
    }
    buf[need] = 0;
    close(fd);

    cJSON *o = cJSON_ParseWithLength(buf, need);
    free(buf);
    if (!cJSON_IsObject(o)) { cJSON_Delete(o); return false; }

    time_t checked = (time_t)json_int(o, "checkedAt");
    const char *v = json_text(o, "voice");
    const char *s = json_text(o, "subtitles");
    const char *l = json_text(o, "languages");
    bool has_data = *v || *s || *l;
    time_t now = time(NULL);
    time_t ttl = has_data ? LANG_TTL_FOUND : LANG_TTL_MISS;
    if (checked <= 0 || now - checked > ttl) {
        cJSON_Delete(o);
        return false;
    }
    copy_text(dst->voice, sizeof dst->voice, v);
    copy_text(dst->subtitles, sizeof dst->subtitles, s);
    copy_text(dst->languages, sizeof dst->languages, l);
    copy_text(dst->source, sizeof dst->source, json_text(o, "source"));
    copy_text(dst->source_label, sizeof dst->source_label, json_text(o, "sourceLabel"));
    dst->checked_at = checked;
    cJSON_Delete(o);
    return true;
}

static void lang_disk_save(int dir_fd, const char *key, const LangEntry *e) {
    if (dir_fd < 0 || !key || !*key) return;
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "voice", e->voice);
    cJSON_AddStringToObject(o, "subtitles", e->subtitles);
    cJSON_AddStringToObject(o, "languages", e->languages);
    cJSON_AddStringToObject(o, "source", e->source);
    cJSON_AddStringToObject(o, "sourceLabel", e->source_label);
    cJSON_AddNumberToObject(o, "checkedAt", (double)e->checked_at);
    char *printed = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!printed) return;

    char tmp[40], dst[32];
    snprintf(tmp, sizeof tmp, "%s.tmp", key);
    snprintf(dst, sizeof dst, "%s.json", key);
    int fd = openat(dir_fd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd >= 0) {
        size_t len = strlen(printed), pos = 0;
        bool ok = true;
        while (pos < len) {
            ssize_t w = write(fd, printed + pos, len - pos);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { ok = false; break; }
            pos += (size_t)w;
        }
        if (close(fd) == 0 && ok) renameat(dir_fd, tmp, dir_fd, dst);
        else unlinkat(dir_fd, tmp, 0);
    }
    free(printed);
}

/* ---- Bounded HTTP fetcher ---- */

typedef struct {
    char *data;
    size_t len, cap, max_bytes;
} PageBuf;

static size_t page_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    PageBuf *pb = userdata;
    if (size && nmemb > SIZE_MAX / size) return 0;
    size_t n = size * nmemb;
    if (pb->len >= pb->max_bytes) return 0;
    if (n > pb->max_bytes - pb->len) n = pb->max_bytes - pb->len;
    if (pb->len + n + 1 > pb->cap) {
        size_t ncap = pb->cap ? pb->cap * 2 : 32768;
        while (ncap < pb->len + n + 1) ncap *= 2;
        if (ncap > pb->max_bytes + 1) ncap = pb->max_bytes + 1;
        char *next = realloc(pb->data, ncap);
        if (!next) return 0;
        pb->data = next;
        pb->cap = ncap;
    }
    memcpy(pb->data + pb->len, ptr, n);
    pb->len += n;
    pb->data[pb->len] = 0;
    return size * nmemb; /* Accept and silently truncate beyond max_bytes */
}

static int page_progress_cb(void *ctx, curl_off_t a, curl_off_t b, curl_off_t c, curl_off_t d) {
    (void)ctx; (void)a; (void)b; (void)c; (void)d;
    pthread_mutex_lock(&lang.mutex);
    bool stop = lang.stop;
    pthread_mutex_unlock(&lang.mutex);
    return stop ? 1 : 0;
}

static bool lang_fetch_url(const char *url, size_t max_bytes, PageBuf *out, long *http_status) {
    memset(out, 0, sizeof *out);
    out->max_bytes = max_bytes ? max_bytes : 512U * 1024U;
    if (http_status) *http_status = 0;
    if (!url || !*url) return false;
#ifdef ORBIT_TEST
    if (strncmp(url, "http://127.0.0.1:", 17) != 0 && strncmp(url, "https://", 8) != 0) return false;
#else
    if (strncmp(url, "https://", 8) != 0) return false;
#endif
    CURL *c = curl_easy_init();
    if (!c) return false;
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
    curl_easy_setopt(c, CURLOPT_MAXREDIRS, 4L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(c, CURLOPT_USERAGENT,
                     "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36");
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, page_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, page_progress_cb);
    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);

    CURLcode rc = curl_easy_perform(c);
    long code = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
    curl_easy_cleanup(c);
    if (http_status) *http_status = code;
    if (rc != CURLE_OK || code != 200 || !out->data || !out->len) {
        free(out->data);
        out->data = NULL;
        out->len = 0;
        return false;
    }
    return true;
}

/* ---- HTML text cleaning & PlayStation Store parser ---- */

static void clean_html_text(const char *src, size_t len, char *out, size_t cap) {
    if (!cap) return;
    out[0] = 0;
    size_t used = 0;
    bool in_tag = false;
    for (size_t i = 0; i < len && used + 1 < cap; ) {
        char ch = src[i];
        if (ch == '<') { in_tag = true; i++; continue; }
        if (ch == '>') { in_tag = false; i++; continue; }
        if (in_tag) { i++; continue; }
        if (ch == '&') {
            const char *rem = src + i;
            size_t rlen = len - i;
            if (rlen >= 5 && !strncasecmp(rem, "&amp;", 5)) {
                out[used++] = '&'; i += 5; continue;
            }
            if (rlen >= 6 && !strncasecmp(rem, "&#038;", 6)) {
                out[used++] = '&'; i += 6; continue;
            }
            if (rlen >= 5 && !strncasecmp(rem, "&#38;", 5)) {
                out[used++] = '&'; i += 5; continue;
            }
            if (rlen >= 6 && !strncasecmp(rem, "&nbsp;", 6)) {
                if (used && out[used - 1] != ' ') out[used++] = ' ';
                i += 6; continue;
            }
            if (rlen >= 6 && !strncasecmp(rem, "&quot;", 6)) {
                out[used++] = '"'; i += 6; continue;
            }
            if (rlen >= 6 && (!strncasecmp(rem, "&apos;", 6) || !strncasecmp(rem, "&#039;", 6))) {
                out[used++] = '\''; i += 6; continue;
            }
            if (rlen >= 7 && (!strncasecmp(rem, "&ndash;", 7) || !strncasecmp(rem, "&mdash;", 7))) {
                out[used++] = '-'; i += 7; continue;
            }
            if (rlen >= 7 && !strncasecmp(rem, "&#8211;", 7)) {
                out[used++] = '-'; i += 7; continue;
            }
        }
        unsigned char uc = (unsigned char)ch;
        if (uc == '\r' || uc == '\n' || uc == '\t' || uc == ' ') {
            if (used && out[used - 1] != ' ') out[used++] = ' ';
            i++;
            continue;
        }
        if (uc < 0x20 || uc == 0x7f) { i++; continue; }
        out[used++] = ch;
        i++;
    }
    while (used && out[used - 1] == ' ') used--;
    out[used] = 0;

    /* Normalize hyphen-separated lists like "English-German-Italian-French"
     * when no commas exist and >= 2 letter-hyphen-letter boundaries occur. */
    if (!strchr(out, ',')) {
        int hyphens = 0;
        for (size_t i = 1; i + 1 < used; i++)
            if (out[i] == '-' && (isalpha((unsigned char)out[i - 1]) || out[i - 1] == ')') &&
                isalpha((unsigned char)out[i + 1]))
                hyphens++;
        if (hyphens >= 2) {
            char norm[512];
            size_t pos = 0;
            for (size_t i = 0; i < used && pos + 2 < sizeof norm && pos + 2 < cap; i++) {
                if (out[i] == '-' && i > 0 && i + 1 < used &&
                    (isalpha((unsigned char)out[i - 1]) || out[i - 1] == ')') &&
                    isalpha((unsigned char)out[i + 1])) {
                    norm[pos++] = ',';
                    norm[pos++] = ' ';
                } else {
                    norm[pos++] = out[i];
                }
            }
            norm[pos] = 0;
            copy_text(out, cap, norm);
        }
    }
}

static bool fetch_orbispatches_content_id(const char *title_id, char *out, size_t cap) {
    out[0] = 0;
    if (!is_cusa_id(title_id)) return false;
    char url[256];
#ifdef ORBIT_TEST
    const char *override = getenv("ORBIT_TEST_ORBISPATCHES_ORIGIN");
    if (!override || !*override) return false;
    snprintf(url, sizeof url, "%s/%s", override, title_id);
#else
    snprintf(url, sizeof url, "https://orbispatches.com/%s", title_id);
#endif
    PageBuf pb = {0};
    long status = 0;
    if (!lang_fetch_url(url, 256U * 1024U, &pb, &status)) return false;

    const char *p = pb.data;
    while ((p = strstr(p, title_id)) != NULL) {
        if (p >= pb.data + 7 && (size_t)(pb.data + pb.len - p) >= 29) {
            const char *cand = p - 7;
            bool ok = isupper((unsigned char)cand[0]) && isupper((unsigned char)cand[1]) &&
                      isdigit((unsigned char)cand[2]) && isdigit((unsigned char)cand[3]) &&
                      isdigit((unsigned char)cand[4]) && isdigit((unsigned char)cand[5]) &&
                      cand[6] == '-' && cand[16] == '_' &&
                      isdigit((unsigned char)cand[17]) && isdigit((unsigned char)cand[18]) &&
                      cand[19] == '-';
            for (int i = 20; ok && i < 36; i++)
                if (!isalnum((unsigned char)cand[i])) ok = false;
            if (ok && cap > 36) {
                memcpy(out, cand, 36);
                out[36] = 0;
                free(pb.data);
                return true;
            }
        }
        p += 9;
    }
    free(pb.data);
    return false;
}

static const char *psn_lang_name(const char *code) {
    static const struct { const char *code; const char *name; } map[] = {
        {"en", "English"}, {"en-US", "English"}, {"en-GB", "English"}, {"en_US", "English"}, {"en_GB", "English"},
        {"fr", "French"}, {"fr-FR", "French"}, {"fr_FR", "French"}, {"fr-CA", "French (Canada)"}, {"fr_CA", "French (Canada)"},
        {"ar", "Arabic"}, {"ar-AE", "Arabic"}, {"ar-SA", "Arabic"},
        {"de", "German"}, {"de-DE", "German"},
        {"es", "Spanish"}, {"es-ES", "Spanish"}, {"es-MX", "Spanish (Latin America)"}, {"es_MX", "Spanish (Latin America)"}, {"es-LA", "Spanish (Latin America)"},
        {"it", "Italian"}, {"it-IT", "Italian"},
        {"pt", "Portuguese"}, {"pt-PT", "Portuguese"}, {"pt-BR", "Portuguese (Brazil)"}, {"pt_BR", "Portuguese (Brazil)"},
        {"ru", "Russian"}, {"pl", "Polish"}, {"tr", "Turkish"}, {"nl", "Dutch"},
        {"ja", "Japanese"}, {"ko", "Korean"},
        {"zh", "Chinese (Simplified)"}, {"zh-Hans", "Chinese (Simplified)"}, {"zh_CN", "Chinese (Simplified)"}, {"zh-CN", "Chinese (Simplified)"},
        {"ch", "Chinese (Traditional)"}, {"zh-Hant", "Chinese (Traditional)"}, {"zh_TW", "Chinese (Traditional)"}, {"zh-TW", "Chinese (Traditional)"},
        {"da", "Danish"}, {"fi", "Finnish"}, {"no", "Norwegian"}, {"nb", "Norwegian"}, {"sv", "Swedish"},
        {"cs", "Czech"}, {"hu", "Hungarian"}, {"el", "Greek"}, {"hr", "Croatian"},
        {"ro", "Romanian"}, {"th", "Thai"}, {"vi", "Vietnamese"}, {"id", "Indonesian"}, {"uk", "Ukrainian"},
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
        if (!strcasecmp(code, map[i].code)) return map[i].name;
    return code;
}

static bool extract_dt_dd(const char *html, const char *marker, char *out, size_t cap) {
    if (out[0]) return true;
    const char *m = strstr(html, marker);
    if (!m) return false;
    const char *dd = strstr(m, "<dd");
    if (!dd || dd - m > 128) return false;
    const char *gt = strchr(dd, '>');
    if (!gt) return false;
    const char *close = strstr(gt + 1, "</dd>");
    if (!close) return false;
    clean_html_text(gt + 1, (size_t)(close - (gt + 1)), out, cap);
    return out[0] != 0;
}

static bool extract_psn_json_langs(const char *html, const char *key, char *out, size_t cap) {
    if (out[0]) return true;
    char pat1[64], pat2[64];
    snprintf(pat1, sizeof pat1, "\\\"%s\\\":[", key);
    snprintf(pat2, sizeof pat2, "\"%s\":[", key);
    const char *p = html;
    while (p && *p) {
        const char *hit1 = strstr(p, pat1);
        const char *hit2 = strstr(p, pat2);
        const char *hit = NULL;
        size_t plen = 0;
        if (hit1 && (!hit2 || hit1 < hit2)) { hit = hit1; plen = strlen(pat1); }
        else if (hit2) { hit = hit2; plen = strlen(pat2); }
        if (!hit) return false;
        const char *arr = hit + plen;
        const char *end = strchr(arr, ']');
        if (!end || end - arr > 1024) { p = hit + plen; continue; }
        if (end == arr) { p = end + 1; continue; } /* empty [] */

        size_t pos = 0;
        const char *q = arr;
        while (q < end) {
            while (q < end && (*q == '\\' || *q == '"' || *q == ',' || *q == ' ')) q++;
            if (q >= end) break;
            const char *s = q;
            while (q < end && *q != '\\' && *q != '"' && *q != ',') q++;
            if (q > s && (size_t)(q - s) < 16) {
                char code[16];
                memcpy(code, s, (size_t)(q - s));
                code[q - s] = 0;
                const char *label = psn_lang_name(code);
                if (!strcasestr_local(out, label)) {
                    int n = snprintf(out + pos, cap - pos, "%s%s", pos ? ", " : "", label);
                    if (n < 0 || (size_t)n >= cap - pos) break;
                    pos += (size_t)n;
                }
            }
        }
        if (out[0]) return true;
        p = end + 1;
    }
    return false;
}

static bool fetch_psstore_one_locale(const char *locale, const char *content_id,
                                     char *voice, size_t vcap, char *subs, size_t scap) {
    char url[256];
#ifdef ORBIT_TEST
    const char *override = getenv("ORBIT_TEST_PSSTORE_ORIGIN");
    if (!override || !*override) return false;
    snprintf(url, sizeof url, "%s/%s/product/%s", override, locale, content_id);
#else
    snprintf(url, sizeof url, "https://store.playstation.com/%s/product/%s", locale, content_id);
#endif
    PageBuf pb = {0};
    long status = 0;
    if (!lang_fetch_url(url, LANG_MAX_PAGE_BYTES, &pb, &status)) return false;

    extract_dt_dd(pb.data, "Voice:</dt>", voice, vcap);
    extract_dt_dd(pb.data, "Screen Languages:</dt>", subs, scap);
    if (!voice[0]) extract_psn_json_langs(pb.data, "spokenLanguages", voice, vcap);
    if (!subs[0]) extract_psn_json_langs(pb.data, "screenLanguages", subs, scap);
    free(pb.data);
    return voice[0] != 0 || subs[0] != 0;
}

static bool fetch_psstore_languages(const char *content_id_in, const char *title_id,
                                    char *voice, size_t vcap, char *subs, size_t scap) {
    char cid[48] = "";
    if (content_id_in && strlen(content_id_in) == 36)
        copy_text(cid, sizeof cid, content_id_in);
    else if (!fetch_orbispatches_content_id(title_id, cid, sizeof cid))
        return false;

    const char *locales[2] = {NULL, NULL};
    if (!strncmp(cid, "EP", 2)) { locales[0] = "en-gb"; locales[1] = "en-ae"; }
    else if (!strncmp(cid, "UP", 2)) { locales[0] = "en-us"; }
    else if (!strncmp(cid, "JP", 2)) { locales[0] = "ja-jp"; locales[1] = "en-hk"; }
    else if (!strncmp(cid, "HP", 2)) { locales[0] = "en-hk"; locales[1] = "en-gb"; }
    else { locales[0] = "en-gb"; locales[1] = "en-us"; }

    for (int i = 0; i < 2 && locales[i]; i++) {
        if (fetch_psstore_one_locale(locales[i], cid, voice, vcap, subs, scap))
            return true;
    }
    return false;
}

/* ---- Worker thread ---- */

static void *lang_worker_fn(void *unused) {
    (void)unused;
    pthread_mutex_lock(&lang.mutex);
    while (!lang.stop) {
        while (!lang.stop && lang.queued == 0)
            pthread_cond_wait(&lang.wake, &lang.mutex);
        if (lang.stop) break;
        size_t slot = lang.queue[0];
        memmove(lang.queue, lang.queue + 1, (--lang.queued) * sizeof lang.queue[0]);
        if (slot >= LANG_CACHE_MAX || lang.entries[slot].state != LANG_PENDING)
            continue;
        LangEntry work = lang.entries[slot];
        int dir_fd = ensure_lang_dir_locked() == 0 ? dup(lang.dir_fd) : -1;
        pthread_mutex_unlock(&lang.mutex);

        char voice[512] = "", subs[512] = "", langs[512] = "";
        char src[24] = "", src_label[64] = "";

        /* Tier 2: PlayStation Store official Voice & Screen Languages. */
        if (work.hint.content_id[0] || is_cusa_id(work.hint.title_id)) {
            if (fetch_psstore_languages(work.hint.content_id, work.hint.title_id,
                                        voice, sizeof voice, subs, sizeof subs)) {
                copy_text(src, sizeof src, "psstore");
                copy_text(src_label, sizeof src_label, "PlayStation Store (official)");
            }
        }

        LangEntry done = work;
        done.state = LANG_DONE;
        done.checked_at = time(NULL);
        copy_text(done.voice, sizeof done.voice, voice);
        copy_text(done.subtitles, sizeof done.subtitles, subs);
        copy_text(done.languages, sizeof done.languages, langs);
        if (src[0]) {
            copy_text(done.source, sizeof done.source, src);
            copy_text(done.source_label, sizeof done.source_label, src_label);
        } else if (done.hint.patch_count > 0) {
            copy_text(done.source, sizeof done.source, "patches");
            copy_text(done.source_label, sizeof done.source_label, "Custom source patches");
        }

        if (dir_fd >= 0) {
            lang_disk_save(dir_fd, done.cache_key, &done);
            close(dir_fd);
        }

        pthread_mutex_lock(&lang.mutex);
        if (!strcmp(lang.entries[slot].game_id, work.game_id) &&
            !strcmp(lang.entries[slot].filter_title_id, work.filter_title_id) &&
            lang.entries[slot].state == LANG_PENDING) {
            lang.entries[slot] = done;
        }
    }
    pthread_mutex_unlock(&lang.mutex);
    return NULL;
}

/* ---- JSON serializer & public API ---- */

static cJSON *lang_entry_json(const LangEntry *e) {
    cJSON *o = cJSON_CreateObject();
    bool has_any = e->voice[0] || e->subtitles[0] || e->languages[0] || e->hint.patch_count > 0;
    const char *st = e->state == LANG_PENDING ? "loading" : has_any ? "ready" : "unavailable";
    cJSON_AddStringToObject(o, "state", st);
    cJSON_AddStringToObject(o, "gameId", e->game_id);
    if (e->hint.title_id[0]) cJSON_AddStringToObject(o, "titleId", e->hint.title_id);
    if (e->voice[0]) cJSON_AddStringToObject(o, "voice", e->voice);
    if (e->subtitles[0]) cJSON_AddStringToObject(o, "subtitles", e->subtitles);
    if (e->languages[0]) cJSON_AddStringToObject(o, "languages", e->languages);
    cJSON *patches = cJSON_AddArrayToObject(o, "patches");
    for (size_t i = 0; i < e->hint.patch_count; i++)
        cJSON_AddItemToArray(patches, cJSON_CreateString(e->hint.patches[i]));
    if (e->source[0]) cJSON_AddStringToObject(o, "source", e->source);
    if (e->source_label[0]) cJSON_AddStringToObject(o, "sourceLabel", e->source_label);
    if (e->hint.source_page_url[0]) cJSON_AddStringToObject(o, "sourcePageUrl", e->hint.source_page_url);
    if (e->checked_at > 0) cJSON_AddNumberToObject(o, "checkedAt", (double)e->checked_at);
    return o;
}

static bool catalog_language_info(const char *game_id, const char *filter_title_id, CustomLanguageHint *out) {
    memset(out, 0, sizeof *out);
    bool found = false;
    bool want_tid = filter_title_id && *filter_title_id;
    pthread_mutex_lock(&orbit.mutex);
    const cJSON *entry = NULL;
    for (unsigned group = 0; group < 3; group++) {
        cJSON_ArrayForEach(entry, (group == 2 ? orbit.game_updates : group ? orbit.addons : orbit.catalog)) {
            if (strcmp(json_text(entry, "gameId"), game_id)) continue;
            const char *etid = json_text(entry, "titleId");
            if (!found || (want_tid && !strcasecmp(etid, filter_title_id))) {
                copy_text(out->title_id, sizeof out->title_id, etid);
                copy_text(out->region, sizeof out->region, json_text(entry, "region"));
                found = true;
                if (!want_tid || !strcasecmp(etid, filter_title_id)) break;
            }
        }
        if (found && (!want_tid || !strcasecmp(out->title_id, filter_title_id))) break;
    }
    pthread_mutex_unlock(&orbit.mutex);
    return found;
}

static size_t pick_cache_slot_locked(const char *game_id, const char *filter_title_id) {
    size_t victim = 0;
    time_t oldest = 0;
    for (size_t i = 0; i < LANG_CACHE_MAX; i++) {
        if (lang.entries[i].state != LANG_EMPTY &&
            !strcmp(lang.entries[i].game_id, game_id) &&
            !strcmp(lang.entries[i].filter_title_id, filter_title_id))
            return i;
        if (lang.entries[i].state == LANG_EMPTY)
            return i;
        if (lang.entries[i].state != LANG_PENDING && (!oldest || lang.entries[i].used_at < oldest)) {
            oldest = lang.entries[i].used_at;
            victim = i;
        }
    }
    return victim;
}

int game_languages_start(void) {
    pthread_attr_t attr;
    if (pthread_attr_init(&attr)) return -1;
    pthread_attr_setstacksize(&attr, ORBIT_THREAD_STACK);
    pthread_mutex_lock(&lang.mutex);
    lang.stop = false;
    int rc = pthread_create(&lang.thread, &attr, lang_worker_fn, NULL);
    lang.started = !rc;
    pthread_mutex_unlock(&lang.mutex);
    pthread_attr_destroy(&attr);
    return rc;
}

void game_languages_stop(void) {
    pthread_mutex_lock(&lang.mutex);
    lang.stop = true;
    bool join = lang.started;
    lang.started = false;
    pthread_cond_broadcast(&lang.wake);
    pthread_mutex_unlock(&lang.mutex);
    if (join) pthread_join(lang.thread, NULL);
    pthread_mutex_lock(&lang.mutex);
    if (lang.dir_fd >= 0) { close(lang.dir_fd); lang.dir_fd = -1; }
    pthread_mutex_unlock(&lang.mutex);
}

int game_languages_get(const char *game_id, const char *title_id, cJSON **out, char *err, size_t cap) {
    *out = NULL;
    if (!lang_id_valid(game_id) || !lang_tid_valid(title_id)) {
        copy_text(err, cap, "Expected valid gameId.");
        return 400;
    }
    char tid_norm[16] = "";
    if (title_id && *title_id) {
        size_t i = 0;
        for (; title_id[i] && i + 1 < sizeof tid_norm; i++)
            tid_norm[i] = (char)toupper((unsigned char)title_id[i]);
        tid_norm[i] = 0;
    }

    time_t now = time(NULL);
    pthread_mutex_lock(&lang.mutex);
    for (size_t i = 0; i < LANG_CACHE_MAX; i++) {
        LangEntry *e = &lang.entries[i];
        if (e->state == LANG_EMPTY || strcmp(e->game_id, game_id) != 0 ||
            strcmp(e->filter_title_id, tid_norm) != 0)
            continue;
        e->used_at = now;
        if (e->state == LANG_PENDING) {
            *out = lang_entry_json(e);
            pthread_mutex_unlock(&lang.mutex);
            return 202;
        }
        bool has_data = e->voice[0] || e->subtitles[0] || e->languages[0];
        time_t ttl = has_data ? LANG_TTL_FOUND : LANG_TTL_MISS;
        if (now - e->checked_at <= ttl) {
            *out = lang_entry_json(e);
            pthread_mutex_unlock(&lang.mutex);
            return 200;
        }
        break;
    }
    int dir_fd = ensure_lang_dir_locked() == 0 ? dup(lang.dir_fd) : -1;
    pthread_mutex_unlock(&lang.mutex);

    CustomLanguageHint hint = {0};
    bool exists = false;
    if (custom_sources_is_id(game_id)) {
        exists = custom_sources_language_info(game_id, tid_norm, &hint);
    } else {
        exists = catalog_language_info(game_id, tid_norm, &hint);
        if (tid_norm[0]) {
            if (exists && strcasecmp(hint.title_id, tid_norm) != 0) {
                /* Custom-only CUSA merged into a built-in catalog game: query that exact CUSA! */
                copy_text(hint.title_id, sizeof hint.title_id, tid_norm);
                hint.region[0] = 0;
            }
            if (custom_sources_language_enrich_by_tid(tid_norm, &hint)) exists = true;
        } else if (exists && hint.title_id[0]) {
            custom_sources_language_enrich_by_tid(hint.title_id, &hint);
        }
    }
    if (!exists) {
        if (dir_fd >= 0) close(dir_fd);
        copy_text(err, cap, "Unknown game.");
        return 404;
    }

    LangEntry entry = {0};
    copy_text(entry.game_id, sizeof entry.game_id, game_id);
    copy_text(entry.filter_title_id, sizeof entry.filter_title_id, tid_norm);
    entry.hint = hint;
    entry.used_at = now;

    /* Cache key binds to title_id/game_id + content_id so shared CUSA lookups reuse cache. */
    char key_mat[1200];
    snprintf(key_mat, sizeof key_mat, "%s\n%s",
             hint.title_id[0] ? hint.title_id : game_id, hint.content_id);
    short_hash16(key_mat, entry.cache_key);

    /* Tier 1: offline .gssource fields already present. */
    if (hint.voice[0] || hint.subtitles[0] || hint.languages[0]) {
        entry.state = LANG_DONE;
        entry.checked_at = now;
        copy_text(entry.voice, sizeof entry.voice, hint.voice);
        copy_text(entry.subtitles, sizeof entry.subtitles, hint.subtitles);
        copy_text(entry.languages, sizeof entry.languages, hint.languages);
        copy_text(entry.source, sizeof entry.source, "gssource");
        copy_text(entry.source_label, sizeof entry.source_label, "Custom source");
        if (dir_fd >= 0) close(dir_fd);
        pthread_mutex_lock(&lang.mutex);
        lang.entries[pick_cache_slot_locked(game_id, tid_norm)] = entry;
        pthread_mutex_unlock(&lang.mutex);
        *out = lang_entry_json(&entry);
        return 200;
    }

    /* Check disk cache before hitting the network. */
    if (dir_fd >= 0) {
        bool hit = lang_disk_load(dir_fd, entry.cache_key, &entry);
        close(dir_fd);
        if (hit) {
            entry.state = LANG_DONE;
            if (!entry.source[0] && entry.hint.patch_count > 0) {
                copy_text(entry.source, sizeof entry.source, "patches");
                copy_text(entry.source_label, sizeof entry.source_label, "Custom source patches");
            }
            pthread_mutex_lock(&lang.mutex);
            lang.entries[pick_cache_slot_locked(game_id, tid_norm)] = entry;
            pthread_mutex_unlock(&lang.mutex);
            *out = lang_entry_json(&entry);
            return 200;
        }
    }

    /* Nothing fetchable online? Return immediately with any local patches/sourcePageUrl. */
    bool can_fetch = (hint.content_id[0] != 0) || is_cusa_id(hint.title_id);
    pthread_mutex_lock(&lang.mutex);
    if (!can_fetch || !lang.started || lang.stop || lang.queued >= LANG_QUEUE_MAX) {
        entry.state = LANG_DONE;
        entry.checked_at = now;
        if (entry.hint.patch_count > 0) {
            copy_text(entry.source, sizeof entry.source, "patches");
            copy_text(entry.source_label, sizeof entry.source_label, "Custom source patches");
        }
        lang.entries[pick_cache_slot_locked(game_id, tid_norm)] = entry;
        pthread_mutex_unlock(&lang.mutex);
        *out = lang_entry_json(&entry);
        return 200;
    }

    size_t slot = pick_cache_slot_locked(game_id, tid_norm);
    entry.state = LANG_PENDING;
    lang.entries[slot] = entry;
    lang.queue[lang.queued++] = slot;
    pthread_cond_signal(&lang.wake);
    *out = lang_entry_json(&lang.entries[slot]);
    pthread_mutex_unlock(&lang.mutex);
    return 202;
}
