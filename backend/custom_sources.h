#ifndef ORBIT_CUSTOM_SOURCES_H
#define ORBIT_CUSTOM_SOURCES_H

#include "orbit.h"

/* Loads persisted custom source metadata and cached title index before state_load(). */
int custom_sources_load(void);
/* Starts the background refresh / update-check / direct-link worker thread. */
int custom_sources_start(void);
void custom_sources_stop(void);

cJSON *custom_sources_status(void);
cJSON *custom_sources_scan_files(void);
int custom_sources_action(const cJSON *input, char *error, size_t cap);
int custom_sources_upload(const char *name, const unsigned char *data, size_t size, char *error, size_t cap);

/* Compact JSON array of summary Release objects for enabled custom sources (caller frees). */
char *custom_sources_catalog_json(size_t *length);
/* Full game metadata + resolved downloadable/external release options for one custom game ID. */
cJSON *custom_sources_game_json(const char *game_id, char *error, size_t cap);

cJSON *custom_sources_download_status(void);
/* Queues a custom-source download. For immediate queues sets *direct_reply and returns 201;
 * for direct URLs requiring header verification queues asynchronously and returns 202. */
int custom_sources_download_request(const cJSON *input, cJSON **direct_reply, char *error, size_t cap);

/* Lookup and gating helpers (safe to call with orbit.mutex held). */
Release *custom_sources_release_find(const char *id);
bool custom_sources_release_enabled_locked(const Release *r);
bool custom_sources_art_url(const char *game_id, char *out, size_t cap);

#define CUSTOM_ART_MAX_CANDIDATES 4
typedef struct {
    char title[256];
    char icons[CUSTOM_ART_MAX_CANDIDATES][2048];
    size_t icon_count;
    char title_ids[CUSTOM_ART_MAX_CANDIDATES][16];
    size_t title_id_count;
} CustomArtInfo;

bool custom_sources_art_info(const char *game_id, CustomArtInfo *out);
void custom_sources_normalize_title(const char *raw, char *out, size_t cap);

#define CUSTOM_LANG_MAX_PATCHES 8
typedef struct {
    char title_id[16];
    char region[8];
    char content_id[48];
    char source_page_url[1024];
    char voice[512];
    char subtitles[512];
    char languages[512];
    char patches[CUSTOM_LANG_MAX_PATCHES][96];
    size_t patch_count;
} CustomLanguageHint;

/* When filter_title_id is non-NULL/non-empty, resolves metadata for that exact CUSA
 * variant inside a merged custom game; otherwise resolves for the primary variant. */
bool custom_sources_language_info(const char *game_id, const char *filter_title_id,
                                  CustomLanguageHint *out);
/* Enriches an existing hint (e.g. for a built-in/merged catalog game) with
 * sourcePageUrl, offline fields, and fan patches from any enabled custom source matching title_id. */
bool custom_sources_language_enrich_by_tid(const char *title_id, CustomLanguageHint *out);
bool custom_sources_is_id(const char *id);
void custom_sources_set_only(bool only);

#endif
