#ifndef ORBIT_GAME_LANGUAGES_H
#define ORBIT_GAME_LANGUAGES_H

#include "orbit.h"

int game_languages_start(void);
void game_languages_stop(void);

/* Looks up voice / subtitle / fan-patch language info for a catalog or custom game.
 * Optional title_id narrows lookup to one CUSA variant of a merged game.
 * Returns 200 (ready or unavailable), 202 (fetching in background), or 404 (unknown game).
 * On 200 or 202, *out receives a newly allocated cJSON object (caller deletes). */
int game_languages_get(const char *game_id, const char *title_id, cJSON **out, char *err, size_t cap);

#endif
