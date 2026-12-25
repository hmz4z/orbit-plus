/* Download links the user pastes (POST /api/v1/links), for files outside the
 * catalogue: a direct link from a file host, TorBox or another debrid service.
 *
 * Each link first gets one small request on this file's own thread (the API
 * answers every request on one thread, so it must never wait for a server). The
 * answer gives the file's name, size and identity, and must be a file, not a web
 * page. Only https links, and the provider guard refuses this console's own
 * network on every connection and redirect. Then the file joins Downloads like a
 * catalogue game: the same queue, connections, pause and resume, and unpacking for
 * one-part ZIP, 7z and RAR archives. Parts of a split archive are kept as they are.
 *
 * Links stay private: status replies name only the host, and the saved queue keeps
 * the link so a download can resume. One batch of up to 20 links at a time. */
#include "links.h"
#include "packages.h"
#include "pkg_stream.h"
#include <ctype.h>
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wake = PTHREAD_COND_INITIALIZER;
static pthread_t thread;
static bool started, stopping, pending;
static atomic_bool cancel;
typedef struct {
    char url[sizeof ((Release *)0)->url];
    char host[128], filename[sizeof ((Release *)0)->filename], state[12], message[256];
    char job_id[sizeof ((Job *)0)->id];
} Item;
static struct {
    char id[33], state[12];
    char replace[sizeof ((Job *)0)->id]; /* Set: items[0] is a fresh link for this download. */
    bool replace_stream;
    Storage drive;
    bool auto_install;
    bool stream_install;
    Item items[ORBIT_MAX_LINKS];
    unsigned count;
} batch = {.state = "idle"};

static bool url_allowed_mode(const char *url, bool allow_http) {
    if (!url || !*url || strlen(url) >= sizeof ((Release *)0)->url) return false;
    for (const unsigned char *p = (const unsigned char *)url; *p; p++)
        if (*p <= 32 || *p >= 127) return false;
    CURLU *parsed = curl_url();
    if (!parsed) return false;
    char *scheme = NULL, *host = NULL, *user = NULL, *password = NULL, *fragment = NULL;
    bool ok = !curl_url_set(parsed, CURLUPART_URL, url, 0) &&
              !curl_url_get(parsed, CURLUPART_SCHEME, &scheme, 0) &&
              !curl_url_get(parsed, CURLUPART_HOST, &host, 0);
    curl_url_get(parsed, CURLUPART_USER, &user, 0);
    curl_url_get(parsed, CURLUPART_PASSWORD, &password, 0);
    curl_url_get(parsed, CURLUPART_FRAGMENT, &fragment, 0);
    ok = ok && host && *host && !user && !password && !fragment;
#ifdef ORBIT_TEST
    (void)allow_http;
    ok = ok && !strcmp(scheme, "http") && !strcmp(host, "127.0.0.1");
#else
    ok = ok && (!strcmp(scheme, "https") || (allow_http && !strcmp(scheme, "http")));
#endif
    curl_free(scheme); curl_free(host); curl_free(user); curl_free(password); curl_free(fragment);
    curl_url_cleanup(parsed);
    return ok;
}
bool link_url_allowed(const char *url) { return url_allowed_mode(url, false); }
bool link_stream_url_allowed(const char *url) { return url_allowed_mode(url, true); }
void link_host(const char *url, char *out, size_t cap) {
    out[0] = 0;
    CURLU *parsed = curl_url();
    char *host = NULL;
    if (parsed && !curl_url_set(parsed, CURLUPART_URL, url, 0) &&
        !curl_url_get(parsed, CURLUPART_HOST, &host, 0) && host && strlen(host) < cap)
        copy_text(out, cap, host);
    curl_free(host);
    curl_url_cleanup(parsed);
}
/* The last part of a link's path, decoded. */
static bool path_name(const char *url, char *out, size_t cap) {
    if (!url || !*url) return false;
    CURLU *parsed = curl_url();
    char *path = NULL;
    bool ok = parsed && !curl_url_set(parsed, CURLUPART_URL, url, 0) &&
              !curl_url_get(parsed, CURLUPART_PATH, &path, 0) && path;
    if (ok) {
        const char *last = strrchr(path, '/');
        last = last ? last + 1 : path;
        ok = *last && provider_percent_decode(last, strlen(last), out, cap) && *out;
    }
    curl_free(path);
    curl_url_cleanup(parsed);
    return ok;
}
static bool ends_with(const char *name, const char *suffix) {
    size_t a = strlen(name), b = strlen(suffix);
    return a > b && !strcasecmp(name + a - b, suffix);
}
/* A name that is safe on every PS4 drive: no folders, control characters or
 * characters exFAT refuses, no leading dots and never "..", at most 150 bytes
 * of whole UTF-8 characters, keeping a short extension when it must shorten. */
static void clean_name(const char *raw, char *out, size_t cap) {
    const char *base = raw;
    for (const char *p = raw; *p; p++)
        if (*p == '/' || *p == '\\') base = p + 1;
    char name[2048];
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)base; *p && n + 1 < sizeof name; p++) {
        if (*p < 32 || *p == 127) continue;
        char c = strchr("\"*:<>?|", *p) ? '_' : (char)*p;
        if (c == '.' && n && name[n - 1] == '.') continue;
        name[n++] = c;
    }
    name[n] = 0;
    if (!utf8_text(name))
        for (char *p = name; *p; p++)
            if ((unsigned char)*p >= 0x80) *p = '_';
    char *start = name;
    while (*start == ' ' || *start == '.') start++;
    n = strlen(start);
    while (n && (start[n - 1] == ' ' || start[n - 1] == '.')) start[--n] = 0;
    if (!n) { copy_text(out, cap, "download"); return; }
    size_t limit = cap - 1 < 150 ? cap - 1 : 150;
    if (n <= limit) { copy_text(out, cap, start); return; }
    const char *dot = strrchr(start, '.');
    size_t extension = dot && strlen(dot) <= 16 && dot != start ? strlen(dot) : 0;
    size_t keep = limit - extension;
    while (keep && ((unsigned char)start[keep] & 0xc0) == 0x80) keep--;
    memcpy(out, start, keep);
    memcpy(out + keep, start + n - extension, extension);
    out[keep + extension] = 0;
}
void link_filename(const char *disposition, const char *final_url, const char *url, char *out, size_t cap) {
    char name[2048] = "";
    if (!(disposition && *disposition && provider_content_filename(disposition, name, sizeof name)) &&
        !path_name(final_url, name, sizeof name) && !path_name(url, name, sizeof name))
        name[0] = 0;
    clean_name(name, out, cap);
}
/* game.part2.rar, game.part02.rar: one part of a split RAR archive. */
static bool rar_part(const char *name) {
    size_t n = strlen(name);
    if (n < 10 || strcasecmp(name + n - 4, ".rar")) return false;
    size_t digits = n - 4;
    while (digits && isdigit((unsigned char)name[digits - 1])) digits--;
    return digits < n - 4 && digits >= 5 && !strncasecmp(name + digits - 5, ".part", 5);
}
static bool split_archive_part(const char *name) {
    if (rar_part(name)) return true;
    size_t n = strlen(name);
    if (n <= 4 || name[n - 4] != '.') return false;
    unsigned char a = (unsigned char)name[n - 3];
    unsigned char b = (unsigned char)name[n - 2];
    unsigned char c = (unsigned char)name[n - 1];
    if (isdigit(a) && isdigit(b) && isdigit(c)) return true;
    if ((a == 'r' || a == 'R' || a == 'z' || a == 'Z') && isdigit(b) && isdigit(c)) return true;
    return false;
}
void link_kind(Release *r) {
    const char *name = r->filename;
    r->compression[0] = 0;
    r->archive_unverified = false;
    if (ends_with(name, ".rar") && !rar_part(name)) copy_text(r->compression, sizeof r->compression, "rar");
    else if (ends_with(name, ".zip")) copy_text(r->compression, sizeof r->compression, "zip");
    else if (ends_with(name, ".7z")) copy_text(r->compression, sizeof r->compression, "7z");
    if (r->compression[0]) {
        /* Like catalogue archives whose contents aren't listed: Orbit looks inside once
         * it has the file, then checks the room to unpack it. */
        r->archive_unverified = true;
        copy_text(r->format, sizeof r->format, "Unknown");
    } else copy_text(r->format, sizeof r->format,
                     ends_with(name, ".pkg") ? "PKG" : ends_with(name, ".exfat") ? "exFAT" :
                     ends_with(name, ".ffpfsc") ? "FFPFSC" : "File");
}
static bool link_release_valid_mode(const Release *r, bool stream) {
    if (strcmp(r->source, "link") || strncmp(r->id, "link-", 5) || strlen(r->id) != 21 ||
        strspn(r->id + 5, "0123456789abcdef") != 16 ||
        !(stream ? link_stream_url_allowed(r->url) : link_url_allowed(r->url)) ||
        !r->title[0] || !utf8_text(r->title) || !r->filename[0] || !utf8_text(r->filename) ||
        r->filename[0] == '.' || strlen(r->filename) > 150 || r->size < 1 ||
        strpbrk(r->filename, "/\\\"*:<>?|") || strstr(r->filename, "..") ||
        r->title_id[0] || r->game_id[0] || r->platform[0] || r->sha256[0] || r->browser_url[0] ||
        r->addon_id[0] || r->base_game_id[0] || r->base_title[0] || r->addon_type[0] ||
        r->content_id[0] || r->requirements[0] || r->content_format[0] ||
        r->archive_password[0] || r->extracted_size)
        return false;
    if (stream && (r->compression[0] || strcmp(r->format, "PKG"))) return false;
    char clean[sizeof r->filename];
    clean_name(r->filename, clean, sizeof clean);
    Release kind = *r;
    link_kind(&kind);
    return !strcmp(clean, r->filename) && !strcmp(kind.compression, r->compression) &&
           !strcmp(kind.format, r->format) && kind.archive_unverified == r->archive_unverified;
}
bool link_release_valid(const Release *r) { return link_release_valid_mode(r, false); }
bool link_stream_release_valid(const Release *r) { return link_release_valid_mode(r, true); }
static void ensure_pkg_name(const char *title_id, char *name, size_t cap) {
    if (ends_with(name, ".pkg")) return;
    if (!*name || !strcmp(name, "download")) {
        snprintf(name, cap, "%s.pkg", title_id && *title_id ? title_id : "package");
        return;
    }
    char with_ext[sizeof ((Release *)0)->filename + 8];
    snprintf(with_ext, sizeof with_ext, "%s.pkg", name);
    clean_name(with_ext, name, cap);
}
/* The same link always gets the same id, so adding it twice to a drive is caught. */
static void link_id(const char *url, char *out, size_t cap) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned length = 0;
    char hex[17] = "0000000000000000";
    if (EVP_Digest(url, strlen(url), digest, &length, EVP_sha256(), NULL) == 1 && length >= 8)
        for (unsigned i = 0; i < 8; i++) snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    snprintf(out, cap, "link-%s", hex);
}
static bool drive_locked(const char *id, const Storage *pin, Storage *out) {
    Storage drives[ORBIT_MAX_STORAGE];
    size_t count = storage_list(drives);
    for (size_t i = 0; i < count; i++)
        if (!strcmp(drives[i].id, id) && (!pin || (drives[i].device == pin->device && drives[i].inode == pin->inode))) {
            *out = drives[i];
            return true;
        }
    return false;
}
static bool default_drive_locked(const char *preferred_id, Storage *out) {
    if (preferred_id && preferred_id[0] && drive_locked(preferred_id, NULL, out))
        return true;
    if (orbit.preferred_storage[0] && drive_locked(orbit.preferred_storage, NULL, out))
        return true;
    if (drive_locked("internal", NULL, out))
        return true;
    Storage drives[ORBIT_MAX_STORAGE];
    size_t count = storage_list(drives);
    if (count > 0) {
        *out = drives[0];
        return true;
    }
    return false;
}
static bool extract_title_id_in_name(const char *name, char out[10]) {
    out[0] = 0;
    if (!name) return false;
    for (const char *p = name; *p; p++) {
        if (p > name && isalnum((unsigned char)p[-1])) continue;
        if (!strncasecmp(p, "CUSA", 4) &&
            isdigit((unsigned char)p[4]) && isdigit((unsigned char)p[5]) &&
            isdigit((unsigned char)p[6]) && isdigit((unsigned char)p[7]) &&
            isdigit((unsigned char)p[8]) && !isalnum((unsigned char)p[9])) {
            for (int i = 0; i < 4; i++) out[i] = (char)toupper((unsigned char)p[i]);
            memcpy(out + 4, p + 4, 5);
            out[9] = 0;
            return true;
        }
    }
    return false;
}
typedef struct {
    unsigned index;
    unsigned group;
    int tier;
    bool as_stream;
    bool fallback_direct;
    bool split_part;
    bool stream_patch;
    char title_id[10];
    char content_id[49];
    Release release;
    char final_url[sizeof ((Release *)0)->url];
    char etag[256], modified[128];
} Probed;
static void sort_probed(Probed *items, unsigned count) {
    for (unsigned i = 1; i < count; i++) {
        Probed cur = items[i];
        unsigned j = i;
        while (j > 0 && (items[j - 1].group > cur.group ||
                         (items[j - 1].group == cur.group && items[j - 1].tier > cur.tier))) {
            items[j] = items[j - 1];
            j--;
        }
        items[j] = cur;
    }
}
/* Classifies a direct-stream PKG's install tier from its PS4 binary header
 * (0: GAME, 1: UPDATE/patch, 2: other, 3: DLC), using filename keywords only as
 * a fallback for FPKG updates that omit the patch flag bit. */
static int stream_pkg_tier(const PkgStreamMeta *meta, const char *filename,
                           const char *final_url, const char *url) {
    int name_tier = orbit_install_tier(filename);
    if (name_tier == 2) {
        char url_name[256] = "";
        link_filename("", final_url, url, url_name, sizeof url_name);
        int url_tier = orbit_install_tier(url_name);
        if (url_tier != 2) name_tier = url_tier;
    }
    if (!strcmp(meta->package_type, "PS4AC") || !strcmp(meta->package_type, "PS4AL"))
        return 3;
    if (!strcmp(meta->package_type, "PS4DP") || meta->patch)
        return 1;
    if (!strcmp(meta->package_type, "PS4GD"))
        return (name_tier == 1 || name_tier == 3) ? name_tier : 0;
    return name_tier;
}
static void replace_check(void) {
    Release r = {0};
    char replace[sizeof batch.replace];
    bool stream = false;
    pthread_mutex_lock(&lock);
    copy_text(r.url, sizeof r.url, batch.items[0].url);
    copy_text(replace, sizeof replace, batch.replace);
    stream = batch.replace_stream;
    copy_text(batch.items[0].state, sizeof batch.items[0].state, "checking");
    copy_text(batch.items[0].message, sizeof batch.items[0].message, "Checking the file…");
    pthread_mutex_unlock(&lock);
    copy_text(r.source, sizeof r.source, "link");
    copy_text(r.id, sizeof r.id, "link-check");
    char error[256] = {0}, job_id[sizeof ((Job *)0)->id] = {0};
    char etag[256] = {0}, modified[128] = {0}, final_url[sizeof r.url] = {0};
    int invalid = -1;
    if (stream) {
        PkgStreamMeta meta;
        invalid = pkg_stream_probe(r.url, "link", &cancel, &meta, error, sizeof error);
        if (!invalid) {
            link_filename(meta.disposition, meta.final_url, r.url, r.filename, sizeof r.filename);
            ensure_pkg_name(meta.title_id, r.filename, sizeof r.filename);
            copy_text(r.title, sizeof r.title, r.filename);
            r.size = meta.size;
            link_kind(&r);
            link_id(r.url, r.id, sizeof r.id);
            copy_text(etag, sizeof etag, meta.etag);
            copy_text(modified, sizeof modified, meta.modified);
            copy_text(final_url, sizeof final_url, meta.final_url);
        }
        OPENSSL_cleanse(meta.final_url, sizeof meta.final_url);
    } else {
        LinkProbe probe;
        invalid = transfer_probe_link(&r, &cancel, &probe, error, sizeof error);
        if (!invalid) {
            link_filename(probe.disposition, probe.final_url, r.url, r.filename, sizeof r.filename);
            copy_text(r.title, sizeof r.title, r.filename);
            r.size = probe.size;
            link_kind(&r);
            link_id(r.url, r.id, sizeof r.id);
            copy_text(etag, sizeof etag, probe.etag);
            copy_text(modified, sizeof modified, probe.modified);
            copy_text(final_url, sizeof final_url, probe.final_url);
        }
        OPENSSL_cleanse(probe.final_url, sizeof probe.final_url);
    }
    bool queued = false;
    pthread_mutex_lock(&orbit.mutex);
    if (orbit.stop || atomic_load(&cancel)) {
        copy_text(error, sizeof error, "Orbit is stopping. Nothing was added to Downloads.");
    } else if (invalid) {
        if (!error[0]) copy_text(error, sizeof error, "This link didn't give Orbit a file.");
    } else {
        Job *job = job_find(replace);
        if (!job) copy_text(error, sizeof error, "This download is no longer in Downloads.");
        else if (job_replace_link_locked(job, &r, etag, modified, error, sizeof error) == 200) {
            if (final_url[0] && strcmp(final_url, r.url) &&
                (stream ? link_stream_url_allowed(final_url) : link_url_allowed(final_url)))
                copy_text(job->resolved_url, sizeof job->resolved_url, final_url);
            else
                OPENSSL_cleanse(job->resolved_url, sizeof job->resolved_url);
            state_save_locked();
            copy_text(job_id, sizeof job_id, job->id);
            queued = true;
        }
    }
    pthread_mutex_unlock(&orbit.mutex);
    OPENSSL_cleanse(final_url, sizeof final_url);
    OPENSSL_cleanse(r.url, sizeof r.url);
    pthread_mutex_lock(&lock);
    Item *item = &batch.items[0];
    OPENSSL_cleanse(item->url, sizeof item->url);
    if (!invalid) copy_text(item->filename, sizeof item->filename, r.filename);
    copy_text(item->state, sizeof item->state, queued ? "queued" : "failed");
    copy_text(item->message, sizeof item->message,
              queued ? "Link replaced. The download continues." : error);
    copy_text(item->job_id, sizeof item->job_id, job_id);
    pthread_mutex_unlock(&lock);
}
static void check_batch(unsigned count, Storage pin, bool auto_install, bool stream_install) {
    Probed *probed = calloc(count ? count : 1, sizeof *probed);
    unsigned valid = 0;
    for (unsigned i = 0; i < count && !stopping; i++) {
        Release r = {0};
        pthread_mutex_lock(&lock);
        copy_text(r.url, sizeof r.url, batch.items[i].url);
        copy_text(batch.items[i].state, sizeof batch.items[i].state, "checking");
        copy_text(batch.items[i].message, sizeof batch.items[i].message, "Checking the file…");
        pthread_mutex_unlock(&lock);
        copy_text(r.source, sizeof r.source, "link");
        copy_text(r.id, sizeof r.id, "link-check");
        char error[256] = {0};
        char etag[256] = {0}, modified[128] = {0}, final_url[sizeof r.url] = {0};
        char stream_title_id[10] = {0};
        char stream_content_id[49] = {0};
        bool stream_patch = false;
        int stream_tier = -1;
        bool item_stream = stream_install;
        bool item_fallback = false;
        bool item_split = false;
        int invalid = -1;
        if (!probed) {
            copy_text(error, sizeof error, "Could not check links right now.");
        } else if (stream_install) {
            PkgStreamMeta meta = {0};
            invalid = pkg_stream_probe(r.url, "link", &cancel, &meta, error, sizeof error);
            if (!invalid) {
                link_filename(meta.disposition, meta.final_url, r.url, r.filename, sizeof r.filename);
                ensure_pkg_name(meta.title_id, r.filename, sizeof r.filename);
                copy_text(r.title, sizeof r.title, r.filename);
                r.size = meta.size;
                link_kind(&r);
                link_id(r.url, r.id, sizeof r.id);
                copy_text(etag, sizeof etag, meta.etag);
                copy_text(modified, sizeof modified, meta.modified);
                copy_text(final_url, sizeof final_url, meta.final_url);
                copy_text(stream_title_id, sizeof stream_title_id, meta.title_id);
                copy_text(stream_content_id, sizeof stream_content_id, meta.content_id);
                stream_patch = meta.patch;
                stream_tier = stream_pkg_tier(&meta, r.filename, final_url, r.url);
            } else if (!orbit.stop && !atomic_load(&cancel) &&
                       !strstr(error, "PS5") && !strstr(error, "web page") &&
                       meta.http_status != 0 && meta.http_status != 401 && meta.http_status != 403 &&
                       meta.http_status != 404 && meta.http_status != 410 &&
                       meta.http_status != 429 && meta.http_status < 500 &&
                       link_url_allowed(r.url)) {
                /* Mixed batches: archives (.zip/.rar/.7z) or non-range/non-streamable PKGs
                 * automatically fall back to Download & install instead of blocking. */
                LinkProbe probe = {0};
                char direct_err[256] = {0};
                if (!transfer_probe_link(&r, &cancel, &probe, direct_err, sizeof direct_err)) {
                    link_filename(probe.disposition, probe.final_url, r.url, r.filename, sizeof r.filename);
                    copy_text(r.title, sizeof r.title, r.filename);
                    r.size = probe.size;
                    link_kind(&r);
                    link_id(r.url, r.id, sizeof r.id);
                    bool is_split = split_archive_part(r.filename);
                    if (r.compression[0] || is_split || meta.http_status == 200 || meta.http_status == 416 ||
                        !strcmp(r.format, "PKG")) {
                        copy_text(etag, sizeof etag, probe.etag);
                        copy_text(modified, sizeof modified, probe.modified);
                        copy_text(final_url, sizeof final_url, probe.final_url);
                        extract_title_id_in_name(r.filename, stream_title_id);
                        item_stream = false;
                        item_fallback = true;
                        item_split = is_split;
                        invalid = 0;
                        error[0] = 0;
                    }
                }
                OPENSSL_cleanse(probe.final_url, sizeof probe.final_url);
            }
            OPENSSL_cleanse(meta.final_url, sizeof meta.final_url);
        } else {
            LinkProbe probe;
            invalid = transfer_probe_link(&r, &cancel, &probe, error, sizeof error);
            if (!invalid) {
                link_filename(probe.disposition, probe.final_url, r.url, r.filename, sizeof r.filename);
                copy_text(r.title, sizeof r.title, r.filename);
                r.size = probe.size;
                link_kind(&r);
                link_id(r.url, r.id, sizeof r.id);
                copy_text(etag, sizeof etag, probe.etag);
                copy_text(modified, sizeof modified, probe.modified);
                copy_text(final_url, sizeof final_url, probe.final_url);
            }
            OPENSSL_cleanse(probe.final_url, sizeof probe.final_url);
        }
        if (!invalid) {
            int tier = item_stream ? stream_tier : orbit_install_tier(r.filename);
            if (!item_stream && tier == 2) {
                char url_name[256] = "";
                link_filename("", final_url, r.url, url_name, sizeof url_name);
                int url_tier = orbit_install_tier(url_name);
                if (url_tier != 2) tier = url_tier;
            }
            unsigned group = 0;
            if (stream_install && stream_title_id[0]) {
                group = valid;
                for (unsigned m = 0; m < valid; m++) {
                    if (probed[m].title_id[0] && !strcmp(probed[m].title_id, stream_title_id)) {
                        group = probed[m].group;
                        break;
                    }
                }
            }
            probed[valid].index = i;
            probed[valid].group = group;
            probed[valid].tier = tier;
            probed[valid].as_stream = item_stream;
            probed[valid].fallback_direct = item_fallback;
            probed[valid].split_part = item_split;
            probed[valid].stream_patch = stream_patch;
            copy_text(probed[valid].title_id, sizeof probed[valid].title_id, stream_title_id);
            copy_text(probed[valid].content_id, sizeof probed[valid].content_id, stream_content_id);
            probed[valid].release = r;
            if (final_url[0] && strcmp(final_url, r.url) &&
                (item_stream ? link_stream_url_allowed(final_url) : link_url_allowed(final_url)))
                copy_text(probed[valid].final_url, sizeof probed[valid].final_url, final_url);
            copy_text(probed[valid].etag, sizeof probed[valid].etag, etag);
            copy_text(probed[valid].modified, sizeof probed[valid].modified, modified);
            valid++;
            OPENSSL_cleanse(final_url, sizeof final_url);
            OPENSSL_cleanse(r.url, sizeof r.url);
            pthread_mutex_lock(&lock);
            copy_text(batch.items[i].filename, sizeof batch.items[i].filename, r.filename);
            pthread_mutex_unlock(&lock);
            continue;
        }
        OPENSSL_cleanse(final_url, sizeof final_url);
        OPENSSL_cleanse(r.url, sizeof r.url);
        if (!error[0]) copy_text(error, sizeof error,
                                 (orbit.stop || atomic_load(&cancel))
                                     ? "Orbit is stopping. Nothing was added to Downloads."
                                     : "This link didn't give Orbit a file.");
        pthread_mutex_lock(&lock);
        Item *item = &batch.items[i];
        OPENSSL_cleanse(item->url, sizeof item->url);
        copy_text(item->state, sizeof item->state, "failed");
        copy_text(item->message, sizeof item->message, error);
        pthread_mutex_unlock(&lock);
    }
    if (probed && valid) {
        sort_probed(probed, valid);
        char prev_job_id[sizeof ((Job *)0)->id] = {0};
        unsigned fallback_count = 0;
        for (unsigned k = 0; k < valid; k++) {
            Probed *p = &probed[k];
            if (stream_install && k > 0 && p->group != probed[k - 1].group)
                prev_job_id[0] = 0;
            char error[256] = {0}, job_id[sizeof ((Job *)0)->id] = {0};
            bool queued = false;
            pthread_mutex_lock(&orbit.mutex);
            Storage drive = {0};
            bool need_drive = !p->as_stream;
            bool have_drive = !need_drive || (pin.id[0] ? drive_locked(pin.id, &pin, &drive)
                                                        : default_drive_locked("", &drive)) ||
                              (p->fallback_direct && default_drive_locked("", &drive));
            if (orbit.stop || atomic_load(&cancel)) {
                copy_text(error, sizeof error, "Orbit is stopping. Nothing was added to Downloads.");
            } else if (!have_drive) {
                copy_text(error, sizeof error, "Reconnect the selected drive first.");
            } else {
                const char *after = (!p->as_stream || p->tier > 0) && prev_job_id[0] ? prev_job_id : NULL;
                if (!after && (auto_install || stream_install) && p->tier > 0) {
                    Job hint = {0};
                    copy_text(hint.filename, sizeof hint.filename, p->release.filename);
                    const Job *earlier = job_find_earlier_tier_locked(&hint);
                    if (earlier) after = earlier->id;
                }
                Job *job = NULL;
                int code = p->as_stream
                               ? job_create_stream_link_locked(&p->release, p->etag, p->modified,
                                                               p->content_id, p->stream_patch,
                                                               after, error, sizeof error, &job)
                               : job_create_link_options_locked(&p->release, &drive, p->etag,
                                                                p->modified,
                                                                p->split_part ? false : (p->fallback_direct ? true : auto_install),
                                                                after, error, sizeof error, &job);
                if ((code == 200 || code == 201) && job) {
                    if (p->final_url[0]) {
                        copy_text(job->resolved_url, sizeof job->resolved_url, p->final_url);
                        state_save_locked();
                    }
                    copy_text(job_id, sizeof job_id, job->id);
                    queued = true;
                    if (p->fallback_direct) fallback_count++;
                    if (job->auto_install && (!p->as_stream || p->tier < 2))
                        copy_text(prev_job_id, sizeof prev_job_id, job->id);
                } else if (auto_install || stream_install) {
                    /* If this link is already downloading/installing, keep later tiers waiting on it. */
                    for (size_t j = 0; j < orbit.job_count; j++) {
                        const Job *ex = &orbit.jobs[j];
                        if (!ex->id[0] || strcmp(ex->release_id, p->release.id) ||
                            (!p->as_stream && strcmp(ex->storage_id, drive.id)) ||
                            (p->as_stream && strcmp(ex->delivery, "stream")))
                            continue;
                        if (!strcmp(ex->status, "cancelled") || !strcmp(ex->status, "error")) continue;
                        if (!strcmp(ex->status, "complete") && !packages_job_pending(ex->id)) continue;
                        if (!p->as_stream || p->tier < 2)
                            copy_text(prev_job_id, sizeof prev_job_id, ex->id);
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&orbit.mutex);
            OPENSSL_cleanse(p->release.url, sizeof p->release.url);
            OPENSSL_cleanse(p->final_url, sizeof p->final_url);
            pthread_mutex_lock(&lock);
            Item *item = &batch.items[p->index];
            OPENSSL_cleanse(item->url, sizeof item->url);
            copy_text(item->filename, sizeof item->filename, p->release.filename);
            copy_text(item->state, sizeof item->state, queued ? "queued" : "failed");
            copy_text(item->message, sizeof item->message,
                      !queued ? error
                      : p->fallback_direct
                          ? (p->split_part
                                 ? "Split archive part queued as a normal download (cannot stream directly)."
                                 : p->release.compression[0]
                                       ? "Archive queued as Download & install (cannot stream directly)."
                                       : "Queued as Download & install (cannot stream directly).")
                          : "Added to Downloads.");
            copy_text(item->job_id, sizeof item->job_id, job_id);
            pthread_mutex_unlock(&lock);
        }
        if (fallback_count > 0) {
            char notice[160];
            if (fallback_count == 1)
                copy_text(notice, sizeof notice,
                          "1 archive/non-stream link queued as Download & install.");
            else
                snprintf(notice, sizeof notice,
                         "%u archive/non-stream links queued as Download & install.",
                         fallback_count);
            notify_console(notice);
        }
    }
    if (probed) {
        for (unsigned k = 0; k < valid; k++) {
            OPENSSL_cleanse(probed[k].release.url, sizeof probed[k].release.url);
            OPENSSL_cleanse(probed[k].final_url, sizeof probed[k].final_url);
        }
        free(probed);
    }
}
static void *worker(void *unused) {
    (void)unused;
    pthread_mutex_lock(&lock);
    while (!stopping) {
        while (!pending && !stopping)
            pthread_cond_wait(&wake, &lock);
        if (stopping) break;
        pending = false;
        bool replacing = batch.replace[0] != 0;
        unsigned count = batch.count;
        Storage drive = batch.drive;
        bool auto_install = batch.auto_install;
        bool stream_install = batch.stream_install;
        pthread_mutex_unlock(&lock);
        if (replacing) replace_check();
        else check_batch(count, drive, auto_install, stream_install);
        pthread_mutex_lock(&lock);
        for (unsigned i = 0; i < batch.count; i++) {
            OPENSSL_cleanse(batch.items[i].url, sizeof batch.items[i].url);
            if (!strcmp(batch.items[i].state, "waiting")) {
                copy_text(batch.items[i].state, sizeof batch.items[i].state, "failed");
                copy_text(batch.items[i].message, sizeof batch.items[i].message,
                          "Orbit is stopping. Nothing was added to Downloads.");
            }
        }
        copy_text(batch.state, sizeof batch.state, "done");
    }
    pthread_mutex_unlock(&lock);
    return NULL;
}
int links_start(void) {
    pthread_attr_t attr;
    if (pthread_attr_init(&attr)) return -1;
    int rc = pthread_attr_setstacksize(&attr, ORBIT_THREAD_STACK);
    if (!rc) rc = pthread_create(&thread, &attr, worker, NULL);
    pthread_attr_destroy(&attr);
    started = !rc;
    return rc;
}
void links_stop(void) {
    if (!started) return;
    atomic_store(&cancel, true);
    pthread_mutex_lock(&lock);
    stopping = true;
    pthread_cond_signal(&wake);
    pthread_mutex_unlock(&lock);
    pthread_join(thread, NULL);
    started = false;
}
/* Starts a batch: the caller filled batch.items' urls and count. */
static int begin_locked(char *error, size_t cap) {
    if (!started || stopping) {
        copy_text(error, cap, "Orbit can't check links right now. Restart Orbit, then try again.");
        return 503;
    }
    if (pending || !strcmp(batch.state, "checking")) {
        copy_text(error, cap, "Orbit is still checking your last links. Try again when it finishes.");
        return 409;
    }
    return 202;
}
int links_request(const cJSON *input, char *error, size_t cap) {
    const cJSON *urls = cJSON_GetObjectItemCaseSensitive(input, "urls");
    int count = cJSON_IsArray(urls) ? cJSON_GetArraySize(urls) : 0;
    if (count < 1) { copy_text(error, cap, "Paste at least one link."); return 400; }
    if (count > ORBIT_MAX_LINKS) {
        _Static_assert(ORBIT_MAX_LINKS == 20, "Update the message below");
        copy_text(error, cap, "Add up to 20 links at a time.");
        return 400;
    }
    const cJSON *auto_inst = cJSON_GetObjectItemCaseSensitive(input, "autoInstall");
    const cJSON *seq_inst = cJSON_GetObjectItemCaseSensitive(input, "sequentialInstall");
    const cJSON *stream_inst = cJSON_GetObjectItemCaseSensitive(input, "streamInstall");
    if ((auto_inst && !cJSON_IsBool(auto_inst)) || (seq_inst && !cJSON_IsBool(seq_inst)) ||
        (stream_inst && !cJSON_IsBool(stream_inst))) {
        copy_text(error, cap,
                  auto_inst && !cJSON_IsBool(auto_inst) ? "Expected autoInstall."
                  : seq_inst && !cJSON_IsBool(seq_inst) ? "Expected sequentialInstall."
                                                        : "Expected streamInstall.");
        return 400;
    }
    bool stream_install = stream_inst && cJSON_IsTrue(stream_inst);
    if (stream_install && !package_platform_available()) {
        copy_text(error, cap, "Package installation is available on a PS4 running the matching Orbit ELF.");
        return 409;
    }
    for (int i = 0; i < count; i++) {
        const cJSON *url = cJSON_GetArrayItem(urls, i);
        if (!cJSON_IsString(url) ||
            !(stream_install ? link_stream_url_allowed(url->valuestring)
                             : link_url_allowed(url->valuestring))) {
            snprintf(error, cap,
                     stream_install ? "Link %d isn't a direct HTTP or HTTPS link."
                                    : "Link %d isn't a download link that starts with https://.",
                     i + 1);
            return 400;
        }
        for (int k = 0; k < i; k++)
            if (!strcmp(cJSON_GetArrayItem(urls, k)->valuestring, url->valuestring)) {
                snprintf(error, cap, "Link %d is the same as link %d.", i + 1, k + 1);
                return 400;
            }
    }
    Storage drive = {0};
    pthread_mutex_lock(&orbit.mutex);
    bool have_drive = stream_install
                          ? (default_drive_locked(json_text(input, "storageId"), &drive) || true)
                          : drive_locked(json_text(input, "storageId"), NULL, &drive);
    bool default_auto = orbit.auto_install;
    pthread_mutex_unlock(&orbit.mutex);
    if (!have_drive) { copy_text(error, cap, "Reconnect the selected drive first."); return 409; }
    pthread_mutex_lock(&lock);
    int code = begin_locked(error, cap);
    if (code == 202) {
        memset(batch.items, 0, sizeof batch.items);
        batch.count = (unsigned)count;
        batch.drive = drive;
        batch.auto_install = stream_install ? true : (auto_inst ? cJSON_IsTrue(auto_inst) : default_auto);
        batch.stream_install = stream_install;
        batch.replace[0] = 0;
        batch.replace_stream = false;
        for (int i = 0; i < count; i++) {
            Item *item = &batch.items[i];
            copy_text(item->url, sizeof item->url, cJSON_GetArrayItem(urls, i)->valuestring);
            link_host(item->url, item->host, sizeof item->host);
            copy_text(item->state, sizeof item->state, "waiting");
        }
        random_hex(batch.id, 16);
        copy_text(batch.state, sizeof batch.state, "checking");
        if (seq_inst) {
            pthread_mutex_unlock(&lock);
            pthread_mutex_lock(&orbit.mutex);
            bool previous_seq = orbit.sequential_install;
            orbit.sequential_install = cJSON_IsTrue(seq_inst);
            if (orbit.sequential_install != previous_seq) {
                if (state_save_locked()) orbit.sequential_install = previous_seq;
                else pthread_cond_broadcast(&orbit.changed);
            }
            pthread_mutex_unlock(&orbit.mutex);
            pthread_mutex_lock(&lock);
        }
        pending = true;
        pthread_cond_signal(&wake);
    }
    pthread_mutex_unlock(&lock);
    return code;
}
int links_replace_request(const char *job_id, const cJSON *input, char *error, size_t cap) {
    const char *url = json_text(input, "url");
    bool is_stream = false;
    pthread_mutex_lock(&orbit.mutex);
    Job *job = job_find(job_id);
    is_stream = job && !strcmp(job->delivery, "stream");
    int code = !job ? 404 : (!strcmp(job->release.source, "link") || !strcmp(job->release.source, "custom")) ? 200 : 400;
    if (code == 404) copy_text(error, cap, "This download is no longer in Downloads.");
    else if (code == 400) copy_text(error, cap, "Only downloads you added from a link can take a new link.");
    else if (!job_can_replace_link(job)) {
        copy_text(error, cap, "Pause the download first, or wait until it stops.");
        code = 409;
    }
    pthread_mutex_unlock(&orbit.mutex);
    if (code != 200) return code;
    if (!(is_stream ? link_stream_url_allowed(url) : link_url_allowed(url))) {
        copy_text(error, cap,
                  is_stream ? "Paste a direct HTTP or HTTPS link to a PS4 PKG file."
                            : "Paste a download link that starts with https://.");
        return 400;
    }
    pthread_mutex_lock(&lock);
    code = begin_locked(error, cap);
    if (code == 202) {
        memset(batch.items, 0, sizeof batch.items);
        batch.count = 1;
        memset(&batch.drive, 0, sizeof batch.drive);
        copy_text(batch.replace, sizeof batch.replace, job_id);
        batch.replace_stream = is_stream;
        batch.stream_install = false;
        copy_text(batch.items[0].url, sizeof batch.items[0].url, url);
        link_host(url, batch.items[0].host, sizeof batch.items[0].host);
        copy_text(batch.items[0].state, sizeof batch.items[0].state, "waiting");
        random_hex(batch.id, 16);
        copy_text(batch.state, sizeof batch.state, "checking");
        pending = true;
        pthread_cond_signal(&wake);
    }
    pthread_mutex_unlock(&lock);
    return code;
}
cJSON *links_status(void) {
    pthread_mutex_lock(&lock);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "id", batch.id);
    cJSON_AddStringToObject(o, "state", batch.state);
    cJSON_AddStringToObject(o, "replaceJobId", batch.replace);
    cJSON *items = cJSON_AddArrayToObject(o, "items");
    for (unsigned i = 0; i < batch.count; i++) {
        const Item *item = &batch.items[i];
        cJSON *x = cJSON_CreateObject();
        cJSON_AddStringToObject(x, "host", item->host);
        cJSON_AddStringToObject(x, "filename", item->filename);
        cJSON_AddStringToObject(x, "state", item->state);
        cJSON_AddStringToObject(x, "message", item->message);
        cJSON_AddStringToObject(x, "jobId", item->job_id);
        cJSON_AddItemToArray(items, x);
    }
    pthread_mutex_unlock(&lock);
    return o;
}
bool links_busy(void) {
    pthread_mutex_lock(&lock);
    bool busy = pending || !strcmp(batch.state, "checking");
    pthread_mutex_unlock(&lock);
    return busy;
}
