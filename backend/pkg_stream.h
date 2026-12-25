#ifndef ORBIT_PKG_STREAM_H
#define ORBIT_PKG_STREAM_H
#include "orbit.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* On-console loopback HTTP proxy for installing remote PS4 PKG URLs directly
 * through BGFT without downloading a staging copy to disk first (1x space).
 * Binds strictly to 127.0.0.1 on an ephemeral port and proxies HTTP Range
 * requests upstream through libcurl with Orbit's CA bundle and socket guard. */

#define PKG_STREAM_HEADER_BYTES 0x440

typedef struct {
    int64_t size;
    long http_status;
    bool unsupported_range;
    char content_id[49];
    char title_id[10];
    char package_type[8]; /* "PS4GD", "PS4AC", "PS4AL", or "PS4DP" */
    bool patch;
    char etag[256];
    char modified[128];
    char disposition[512];
    char final_url[sizeof ((Release *)0)->url];
    unsigned char header[PKG_STREAM_HEADER_BYTES];
    size_t header_len;
} PkgStreamMeta;

int pkg_stream_start(void);
void pkg_stream_stop(void);
int pkg_stream_port(void);

/* Fetches bytes 0..1087 from `url` via Range request, verifies HTTP 206 support
 * and a valid PS4 CNT PKG header, and populates `out`. Never writes to disk. */
int pkg_stream_probe(const char *url, const char *source, atomic_bool *cancel,
                     PkgStreamMeta *out, char *error, size_t cap);

/* Registers an upstream PKG URL on the loopback proxy and writes its local
 * http://127.0.0.1:<port>/pkg/<token>.pkg address into `local_url`. `connections`
 * selects the maximum parallel upstream segments (1 disables segmentation).
 * When `existing_token` is a valid 64-hex token, it is reused so a paused BGFT
 * task can resume against the same local URL. Returns a non-negative slot handle
 * on success, or -1 on error. */
int pkg_stream_register(const char *url, const char *fallback_url, const char *source,
                        int64_t size, unsigned connections,
                        const unsigned char *header, size_t header_len,
                        const char *existing_token,
                        char out_token[65],
                        char *local_url, size_t local_cap);

/* Marks the slot cancelled so any active upstream transfer aborts promptly. */
void pkg_stream_cancel(int slot);

/* Waits for active proxy requests on `slot` to finish, wipes secrets, and frees it. */
void pkg_stream_unregister(int slot);

/* Diagnostics for the owning stream job. */
uint64_t pkg_stream_bytes_sent(int slot);
uint64_t pkg_stream_bytes_received(int slot);
unsigned pkg_stream_active_connections(int slot);
void pkg_stream_last_error(int slot, long *http_status, int *curl_code);
void pkg_stream_telemetry(int slot, unsigned *chunk_mib, unsigned *ring_slots,
                          unsigned *rate_hits, long *rate_status);

#endif
