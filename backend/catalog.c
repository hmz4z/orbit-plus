/* Metadata-only embedded catalogue (zero download links).
 * Remote built-in catalogue updates are disabled in BYO-source builds. */
#include "catalog.h"
#include "orbit.h"
#include "custom_sources.h"
#include "links.h"
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <zlib.h>

#define CATALOG_FEED_VERSION 8

static bool text_field(const cJSON *o, const char *key, char *out, size_t cap, bool required) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    if (!required && (!v || cJSON_IsNull(v))) {
        out[0] = 0;
        return true;
    }
    if (!cJSON_IsString(v) || strlen(v->valuestring) >= cap || (required && !*v->valuestring))
        return false;
    for (const unsigned char *p = (const void *)v->valuestring; *p; p++)
        if (*p < 32 || *p == 127)
            return false;
    copy_text(out, cap, v->valuestring);
    return true;
}
static bool identifier(const char *id) {
    if (!*id)
        return false;
    for (; *id; id++)
        if (!isalnum((unsigned char)*id) && *id != '-' && *id != '_' && *id != '.')
            return false;
    return true;
}
/* "1.27": digits, one dot, two digits (game versions and PS4 firmware alike). */
static bool dotted_version(const char *v) {
    size_t major = strspn(v, "0123456789");
    return major >= 1 && major <= 2 && v[major] == '.' && strlen(v + major + 1) == 2 &&
           strspn(v + major + 1, "0123456789") == 2;
}
/* Display and installation context is never a transfer path or proof of compatibility. */
int release_context_parse(const cJSON *x, Release *r) {
    if (!x || cJSON_IsNull(x)) return 0;
    if (!cJSON_IsObject(x)) return -1;
#define FIELD(k, f) if (!text_field(x, k, r->f, sizeof r->f, false)) return -1
    FIELD("title", title); FIELD("titleId", title_id); FIELD("platform", platform);
    FIELD("gameId", game_id); FIELD("format", format);
    FIELD("contentFormat", content_format);
    FIELD("addonId", addon_id); FIELD("baseGameId", base_game_id);
    FIELD("baseGameTitle", base_title); FIELD("addonType", addon_type); FIELD("contentId", content_id);
    FIELD("updateVersion", update_version); FIELD("requiredFirmware", required_firmware);
#undef FIELD
    char update_id[64];
    if (!text_field(x, "updateId", update_id, sizeof update_id, false)) return -1;
    const cJSON *backport = cJSON_GetObjectItemCaseSensitive(x, "backport");
    if (backport && !cJSON_IsBool(backport) && !cJSON_IsNull(backport)) return -1;
    r->backport = cJSON_IsTrue(backport);
    const cJSON *requirements = cJSON_GetObjectItemCaseSensitive(x, "requirements");
    if (r->update_version[0] || update_id[0]) {
        /* A game update: its own id, the game it updates, its version and firmware. */
        if (r->addon_id[0] || r->content_id[0] || r->addon_type[0] || requirements ||
            strcmp(update_id, r->game_id) || !identifier(r->game_id) ||
            !identifier(r->base_game_id) || !strcmp(r->base_game_id, r->game_id) || !r->base_title[0] ||
            !dotted_version(r->update_version) || !dotted_version(r->required_firmware) ||
            strncmp(r->title_id, "CUSA", 4) || (*r->platform && strcmp(r->platform, "ps4")) ||
            (strcmp(r->format, "PKG") && strcmp(r->format, "FPKG"))) return -1;
        return 0;
    }
    if (r->required_firmware[0] || r->backport) return -1;
    if (r->addon_id[0]) {
        if (!identifier(r->addon_id) || strcmp(r->addon_id, r->game_id) ||
            !identifier(r->base_game_id) || !strcmp(r->base_game_id, r->game_id) || !r->base_title[0] ||
            (strcmp(r->addon_type, "expansion") && strcmp(r->addon_type, "content-pack") &&
             strcmp(r->addon_type, "activation") && strcmp(r->addon_type, "bundle")) ||
            (strcmp(r->format, "PKG") && strcmp(r->format, "FPKG") && strcmp(r->format, "Unknown")) ||
            !cJSON_IsObject(requirements)) return -1;
        if (r->content_id[0]) {
            if ((strlen(r->content_id) < 21 || strlen(r->content_id) > 36) || r->content_id[6] != '-' || r->content_id[16] != '_' ||
                r->content_id[19] != '-' || strncmp(r->content_id + 7, r->title_id, 9)) return -1;
            for (const char *p = r->content_id; *p; p++)
                if (!(*p >= 'A' && *p <= 'Z') && !isdigit((unsigned char)*p) && *p != '_' && *p != '-') return -1;
        }
        const cJSON *tids = cJSON_GetObjectItemCaseSensitive(requirements, "titleIds");
        const cJSON *tid = cJSON_GetArrayItem(tids, 0);
        char edition[256], minimum[32], notes[1024];
        if (!cJSON_IsArray(tids) || cJSON_GetArraySize(tids) != 1 || !cJSON_IsString(tid) ||
            strcmp(tid->valuestring, r->title_id) ||
            !text_field(requirements, "edition", edition, sizeof edition, false) ||
            !text_field(requirements, "minimumVersion", minimum, sizeof minimum, false) ||
            !text_field(requirements, "notes", notes, sizeof notes, false)) return -1;
        char *encoded = cJSON_PrintUnformatted(requirements);
        if (!encoded) return -1;
        bool fits = strlen(encoded) < sizeof r->requirements;
        if (fits) copy_text(r->requirements, sizeof r->requirements, encoded);
        free(encoded);
        if (!fits) return -1;
    } else if (r->base_game_id[0] || r->base_title[0] || r->addon_type[0] || r->content_id[0] || requirements) return -1;
    return 0;
}
cJSON *release_context_json(const Release *r) {
    cJSON *o = cJSON_CreateObject();
#define FIELD(k, f) cJSON_AddStringToObject(o, k, r->f)
    FIELD("title", title); FIELD("titleId", title_id); FIELD("platform", platform);
    FIELD("gameId", game_id); FIELD("format", format);
    if (r->content_format[0]) { FIELD("contentFormat", content_format); }
    if (r->addon_id[0]) {
        FIELD("addonId", addon_id); FIELD("baseGameId", base_game_id); FIELD("baseGameTitle", base_title);
        FIELD("addonType", addon_type); FIELD("contentId", content_id);
        cJSON_AddItemToObject(o, "requirements", cJSON_Parse(r->requirements));
    }
    if (r->update_version[0]) {
        cJSON_AddStringToObject(o, "updateId", r->game_id);
        FIELD("baseGameId", base_game_id); FIELD("baseGameTitle", base_title);
        FIELD("updateVersion", update_version); FIELD("requiredFirmware", required_firmware);
        cJSON_AddBoolToObject(o, "backport", r->backport);
    }
#undef FIELD
    return o;
}
int release_parse(const cJSON *x, Release *r, bool diagnostic) {
    memset(r, 0, sizeof *r);
    if (!cJSON_IsObject(x))
        return -1;
#define FIELD(k, f, required) if (!text_field(x, k, r->f, sizeof r->f, required)) return -1
    FIELD("id", id, true);
    FIELD("title", title, true);
    FIELD("titleId", title_id, false);
    FIELD("platform", platform, false);
    FIELD("gameId", game_id, false);
    FIELD("filename", filename, true);
    FIELD("url", url, true);
    FIELD("sha256", sha256, false);
    FIELD("sourceId", source, false);
    FIELD("format", format, false);
    FIELD("contentFormat", content_format, false);
    FIELD("browserUrl", browser_url, false);
    FIELD("compression", compression, false);
    FIELD("archivePassword", archive_password, false);
    FIELD("addonId", addon_id, false);
    FIELD("baseGameId", base_game_id, false);
    FIELD("baseGameTitle", base_title, false);
    FIELD("addonType", addon_type, false);
    FIELD("contentId", content_id, false);
    FIELD("customSourceId", custom_source_id, false);
#undef FIELD
    const cJSON *size = cJSON_GetObjectItemCaseSensitive(x, "sizeBytes");
    if (!identifier(r->id) || !cJSON_IsNumber(size) || !isfinite(size->valuedouble) ||
        size->valuedouble < 1 || size->valuedouble > 9007199254740991.0 ||
        floor(size->valuedouble) != size->valuedouble || strchr(r->filename, '/') ||
        strchr(r->filename, '\\') || strstr(r->filename, ".."))
        return -1;
    r->size = (int64_t)size->valuedouble;
    /* A download from a link the user pasted: only ever from the saved queue. */
    if (!strcmp(r->source, "link")) {
        const cJSON *contents = cJSON_GetObjectItemCaseSensitive(x, "archiveContents");
        const cJSON *extracted = cJSON_GetObjectItemCaseSensitive(x, "extractedBytes");
        r->archive_unverified = cJSON_IsString(contents) && !strcmp(contents->valuestring, "unverified");
        if ((contents && !r->archive_unverified) || (extracted && !cJSON_IsNull(extracted)) ||
            cJSON_GetObjectItemCaseSensitive(x, "requirements")) return -1;
        return diagnostic && (link_release_valid(r) || link_stream_release_valid(r)) ? 0 : -1;
    }
    if (diagnostic && (custom_sources_is_id(r->id) || !strcmp(r->source, "custom"))) {
        if (*r->sha256) {
            if (strlen(r->sha256) != 64) return -1;
            for (const char *p = r->sha256; *p; p++)
                if (!isxdigit((unsigned char)*p)) return -1;
        }
        const cJSON *contents = cJSON_GetObjectItemCaseSensitive(x, "archiveContents");
        r->archive_unverified = cJSON_IsString(contents) && !strcmp(contents->valuestring, "unverified");
        return (!strcmp(r->source, "custom") ? link_url_allowed(r->url)
                : (provider_url_supported(r) || provider_browser_supported(r))) ? 0 : -1;
    }
    if (*r->sha256) {
        if (strlen(r->sha256) != 64)
            return -1;
        for (const char *p = r->sha256; *p; p++)
            if (!isxdigit((unsigned char)*p))
                return -1;
    }
    /* A compressed option names its archive type and the total size of the
     * files inside, which space checks reserve alongside the archive. */
    const cJSON *contents = cJSON_GetObjectItemCaseSensitive(x, "archiveContents");
    r->archive_unverified = cJSON_IsString(contents) && !strcmp(contents->valuestring, "unverified");
    if ((contents && !r->archive_unverified) ||
        (r->archive_unverified != !strcmp(r->format, "Unknown")) ||
        (r->archive_unverified && !*r->compression)) return -1;
    if (r->content_format[0] && (strcmp(r->content_format, "LZ4") ||
        strncmp(r->title_id, "PPSA", 4) || r->addon_id[0] || !r->compression[0] ||
        (strcmp(r->format, "Unknown") && strcmp(r->format, "Game folder")))) return -1;
    const cJSON *extracted = cJSON_GetObjectItemCaseSensitive(x, "extractedBytes");
    if (*r->compression) {
        const char *suffix = !strcmp(r->compression, "zip") ? ".zip"
                             : !strcmp(r->compression, "7z") ? ".7z"
                             : !strcmp(r->compression, "rar") ? ".rar" : NULL;
        size_t length = strlen(r->filename), k = suffix ? strlen(suffix) : 0;
        /* Preserve a provider's .7z name when the actual decoder is RAR.
         * Extraction continues to require RAR data. */
        if (suffix && !strcmp(r->compression, "rar") && length > 3 &&
            !strcasecmp(r->filename + length - 3, ".7z")) {
            suffix = ".7z";
            k = 3;
        }
        if (!suffix || length <= k || strcasecmp(r->filename + length - k, suffix) ||
            (r->archive_unverified ? extracted && !cJSON_IsNull(extracted) :
             !cJSON_IsNumber(extracted) || !isfinite(extracted->valuedouble) ||
             extracted->valuedouble < 1 || extracted->valuedouble > 9007199254740991.0 ||
             floor(extracted->valuedouble) != extracted->valuedouble))
            return -1;
        r->extracted_size = r->archive_unverified ? 0 : (int64_t)extracted->valuedouble;
    } else if ((extracted && !cJSON_IsNull(extracted)) || *r->archive_password)
        return -1;
    if (!strcmp(r->id, "orbit-network-check"))
        return diagnostic && r->size == 1084 &&
            !strcmp(r->filename, "Orbit-connection-test.txt") &&
            !strcmp(r->url, "https://raw.githubusercontent.com/DaveGamble/cJSON/v1.7.19/LICENSE") &&
            !strcmp(r->sha256, "a36dda207c36db5818729c54e7ad4e8b0c6fba847491ba64f372c1a2037b6d5c") ? 0 : -1;
    if (!identifier(r->game_id) || !*r->title_id ||
        (strcmp(r->format, "FFPFSC") && strcmp(r->format, "exFAT") && strcmp(r->format, "FPKG") && strcmp(r->format, "PKG") &&
         ((strcmp(r->format, "Game folder") || !r->compression[0]) && !r->archive_unverified)))
        return -1;
    if (strlen(r->title_id) != 9 ||
        (strncmp(r->title_id, "PPSA", 4) && strncmp(r->title_id, "CUSA", 4))) return -1;
    for (int k = 4; k < 9; k++) if (!isdigit((unsigned char)r->title_id[k])) return -1;
    const char *platform = !strncmp(r->title_id, "CUSA", 4) ? "ps4" : "ps5";
    if ((*r->platform && strcmp(r->platform, platform)) ||
        (!strcmp(platform, "ps4") && strcmp(r->format, "FPKG") && strcmp(r->format, "PKG") && !r->archive_unverified) ||
        (!strcmp(platform, "ps5") && !strcmp(r->format, "PKG") && !r->addon_id[0])) return -1;
    copy_text(r->platform, sizeof r->platform, platform);
    if (release_context_parse(x, r)) return -1;
    const char *prefixes[] = {"PPSA", "CUSA"};
    for (size_t k = 0; k < 2; k++)
        for (const char *p = strstr(r->filename, prefixes[k]); p; p = strstr(p + 4, prefixes[k]))
            if (strncmp(p, r->title_id, 9) || isdigit((unsigned char)p[9])) return -1;
#ifdef ORBIT_TEST
    if (provider_supported(r)) return 0;
#endif
    return (provider_url_supported(r) || provider_browser_supported(r)) &&
        (!r->browser_url[0] || provider_browser_supported(r)) ? 0 : -1;
}
cJSON *release_json(const Release *r) {
    cJSON *o = cJSON_CreateObject();
#define FIELD(k, f) cJSON_AddStringToObject(o, k, r->f)
    FIELD("id", id); FIELD("title", title); FIELD("titleId", title_id);
    FIELD("gameId", game_id); FIELD("filename", filename); FIELD("url", url);
    FIELD("platform", platform);
    FIELD("sha256", sha256); FIELD("sourceId", source); FIELD("format", format);
    if (r->content_format[0]) { FIELD("contentFormat", content_format); }
    if (r->addon_id[0]) {
        FIELD("addonId", addon_id); FIELD("baseGameId", base_game_id);
        FIELD("baseGameTitle", base_title); FIELD("addonType", addon_type);
        if (r->content_id[0]) { FIELD("contentId", content_id); }
        cJSON_AddItemToObject(o, "requirements", cJSON_Parse(r->requirements));
    }
    if (r->update_version[0]) {
        cJSON_AddStringToObject(o, "updateId", r->game_id);
        FIELD("baseGameId", base_game_id); FIELD("baseGameTitle", base_title);
        FIELD("updateVersion", update_version); FIELD("requiredFirmware", required_firmware);
        cJSON_AddBoolToObject(o, "backport", r->backport);
    }
    if (r->browser_url[0]) { FIELD("browserUrl", browser_url); }
    if (r->custom_source_id[0]) { FIELD("customSourceId", custom_source_id); }
    if (r->compression[0]) {
        FIELD("compression", compression);
        if (r->archive_password[0]) { FIELD("archivePassword", archive_password); }
        if (r->archive_unverified) cJSON_AddStringToObject(o, "archiveContents", "unverified");
        else cJSON_AddNumberToObject(o, "extractedBytes", (double)r->extracted_size);
    }
#undef FIELD
    cJSON_AddNumberToObject(o, "sizeBytes", (double)r->size);
    return o;
}
void release_download_title(const Release *r, char *out, size_t cap) {
    if (r->addon_id[0]) snprintf(out, cap, "%s · %s · DLC", r->base_title, r->title);
    else if (r->update_version[0]) snprintf(out, cap, "%s · Update %s", r->base_title, r->update_version);
    else copy_text(out, cap, r->title);
}
int catalog_init(void) {
    size_t length = catalog_plain_size;
    unsigned char *plain = malloc(length + 1);
    uLongf inflated = (uLongf)length;
    int unpacked = plain ? uncompress(plain, &inflated, catalog_data, (uLong)sizeof catalog_data) : Z_MEM_ERROR;
    if (unpacked != Z_OK || inflated != length) {
        free(plain);
        return -1;
    }
    plain[length] = 0;
    const char *end = NULL;
    cJSON *doc = cJSON_ParseWithLengthOpts((char *)plain, length + 1, &end, true);
    bool valid = end == (char *)plain + length &&
                 cJSON_IsObject(doc) &&
                 json_int(doc, "schemaVersion") == 1 &&
                 cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(doc, "metadataOnly")) &&
                 cJSON_IsArray(cJSON_GetObjectItemCaseSensitive(doc, "games"));
    free(plain);
    if (!valid) {
        cJSON_Delete(doc);
        return -1;
    }
    cJSON *games = cJSON_DetachItemFromObjectCaseSensitive(doc, "games");
    cJSON_Delete(doc);
    cJSON *addons = cJSON_CreateArray();
    cJSON *updates = cJSON_CreateArray();
    if (!games || !addons || !updates) {
        cJSON_Delete(games);
        cJSON_Delete(addons);
        cJSON_Delete(updates);
        return -1;
    }
    orbit.catalog = games;
    orbit.addons = addons;
    orbit.game_updates = updates;
    orbit.catalog_revision = catalog_revision;
    orbit.catalog_generation++;
    memset(&orbit.releases[0], 0, sizeof orbit.releases[0]);
    Release *test = &orbit.releases[0];
    copy_text(test->id, sizeof test->id, "orbit-network-check");
    copy_text(test->title, sizeof test->title, "Orbit connection test");
    copy_text(test->filename, sizeof test->filename, "Orbit-connection-test.txt");
    copy_text(test->url, sizeof test->url, "https://raw.githubusercontent.com/DaveGamble/cJSON/v1.7.19/LICENSE");
    copy_text(test->sha256, sizeof test->sha256, "a36dda207c36db5818729c54e7ad4e8b0c6fba847491ba64f372c1a2037b6d5c");
    test->size = 1084;
    orbit.release_count = 1;
    return 0;
}
void catalog_load_cache(void) {
    /* Stale on-disk catalogue caches are ignored in metadata-only BYO-source builds. */
}
int catalog_start(void) {
    return 0;
}
void catalog_stop(void) {
}
cJSON *catalog_status(void) {
    cJSON *o = cJSON_CreateObject();
    pthread_mutex_lock(&orbit.mutex);
    cJSON_AddBoolToObject(o, "available", false);
    cJSON_AddBoolToObject(o, "busy", false);
    cJSON_AddBoolToObject(o, "cached", false);
    cJSON_AddNumberToObject(o, "revision", orbit.catalog_revision);
    cJSON_AddNumberToObject(o, "feedVersion", CATALOG_FEED_VERSION);
    cJSON_AddNumberToObject(o, "gameCount", 0);
    cJSON_AddNumberToObject(o, "addonCount", 0);
    cJSON_AddNumberToObject(o, "updateCount", 0);
    cJSON_AddNumberToObject(o, "checkedAt", 0);
    cJSON_AddNumberToObject(o, "updatedAt", 0);
    cJSON_AddNumberToObject(o, "checkAfter", 0);
    cJSON_AddNumberToObject(o, "nextCheck", 0);
    cJSON_AddStringToObject(o, "error", "");
    pthread_mutex_unlock(&orbit.mutex);
    return o;
}
int catalog_refresh(char *error, size_t cap) {
    copy_text(error, cap, "Built-in catalogue refresh is disabled. Manage custom sources instead.");
    return 409;
}
