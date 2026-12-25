#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "download_policy.h"
#include <stddef.h>
#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
typedef struct { const char *key; size_t offset; unsigned min, max; } Field;
static const Field fields[] = {
    {"downloadRetries", offsetof(DownloadPolicy, retries), 0, 10},
    {"downloadRetryDelay", offsetof(DownloadPolicy, delay), 1, 300},
    {"downloadStallTimeout", offsetof(DownloadPolicy, timeout), 15, 600},
    {"downloadMinSpeed", offsetof(DownloadPolicy, min_speed), 1, 1024},
};
static unsigned *field(DownloadPolicy *policy, const Field *f) {
    return (unsigned *)((char *)policy + f->offset);
}
static bool valid(const cJSON *value, const Field *f) {
    return cJSON_IsNumber(value) && isfinite(value->valuedouble) &&
        value->valuedouble >= f->min && value->valuedouble <= f->max &&
        value->valuedouble == value->valueint;
}
void download_policy_json(cJSON *object, const DownloadPolicy *policy) {
    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++)
        cJSON_AddNumberToObject(object, fields[i].key,
            *(const unsigned *)((const char *)policy + fields[i].offset));
}
bool download_policy_patch(const cJSON *object, DownloadPolicy *policy) {
    DownloadPolicy next = *policy;
    const cJSON *item;
    cJSON_ArrayForEach(item, object) {
        bool known = item->string && (!strcmp(item->string, "concurrentDownloads") || !strcmp(item->string, "downloadConnections"));
        for (size_t i = 0; item->string && i < sizeof fields / sizeof *fields; i++)
            if (!strcmp(item->string, fields[i].key)) known = true;
        if (!known) return false;
    }
    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++) {
        const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, fields[i].key);
        if (!value) continue;
        if (!valid(value, &fields[i])) return false;
        *field(&next, &fields[i]) = (unsigned)value->valueint;
    }
    *policy = next;
    return true;
}
void download_policy_load(const cJSON *object, DownloadPolicy *policy) {
    *policy = (DownloadPolicy)DOWNLOAD_POLICY_DEFAULT;
    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++) {
        const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, fields[i].key);
        if (valid(value, &fields[i])) *field(policy, &fields[i]) = (unsigned)value->valueint;
    }
}

#define HOST_RATE_LIMIT_SLOTS 16
#define HOST_RATE_LIMIT_TTL_SECS 1800

typedef struct {
    char host[128];
    unsigned max_conns;
    time_t updated_at;
} HostRateLimitEntry;

static pthread_mutex_t host_limit_mutex = PTHREAD_MUTEX_INITIALIZER;
static HostRateLimitEntry host_limits[HOST_RATE_LIMIT_SLOTS];

static time_t monotonic_secs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

static bool host_cap_ignored(const char *host) {
    if (!host || !*host) return true;
#ifdef ORBIT_TEST
    if (!strcasecmp(host, "127.0.0.1") || !strcasecmp(host, "localhost")) {
        const char *env = getenv("ORBIT_TEST_ENABLE_HOST_CAP");
        if (!env || strcmp(env, "1")) return true;
    }
#endif
    return false;
}

static HostRateLimitEntry *find_active_locked(const char *host, time_t now) {
    for (size_t i = 0; i < HOST_RATE_LIMIT_SLOTS; i++) {
        HostRateLimitEntry *e = &host_limits[i];
        if (!e->host[0]) continue;
        if (now - e->updated_at >= HOST_RATE_LIMIT_TTL_SECS) {
            e->host[0] = 0;
            e->max_conns = 0;
            e->updated_at = 0;
            continue;
        }
        if (!strcasecmp(e->host, host)) return e;
    }
    return NULL;
}

unsigned host_rate_limit_cap(const char *host, unsigned requested) {
    if (host_cap_ignored(host) || requested <= 1) return requested;
    time_t now = monotonic_secs();
    pthread_mutex_lock(&host_limit_mutex);
    HostRateLimitEntry *e = find_active_locked(host, now);
    unsigned cap = e && e->max_conns > 0 && e->max_conns < requested ? e->max_conns : requested;
    pthread_mutex_unlock(&host_limit_mutex);
    return cap;
}

bool host_rate_limit_limited(const char *host) {
    if (host_cap_ignored(host)) return false;
    time_t now = monotonic_secs();
    pthread_mutex_lock(&host_limit_mutex);
    bool limited = find_active_locked(host, now) != NULL;
    pthread_mutex_unlock(&host_limit_mutex);
    return limited;
}

void host_rate_limit_record(const char *host, unsigned safe_conns) {
    if (host_cap_ignored(host)) return;
    if (safe_conns < 1) safe_conns = 1;
    time_t now = monotonic_secs();
    pthread_mutex_lock(&host_limit_mutex);
    HostRateLimitEntry *e = find_active_locked(host, now);
    if (e) {
        if (safe_conns < e->max_conns || e->max_conns == 0)
            e->max_conns = safe_conns;
        e->updated_at = now;
        pthread_mutex_unlock(&host_limit_mutex);
        return;
    }
    HostRateLimitEntry *slot = &host_limits[0];
    for (size_t i = 0; i < HOST_RATE_LIMIT_SLOTS; i++) {
        if (!host_limits[i].host[0]) {
            slot = &host_limits[i];
            break;
        }
        if (host_limits[i].updated_at < slot->updated_at)
            slot = &host_limits[i];
    }
    size_t len = strlen(host);
    if (len >= sizeof slot->host) len = sizeof slot->host - 1;
    memcpy(slot->host, host, len);
    slot->host[len] = 0;
    slot->max_conns = safe_conns;
    slot->updated_at = now;
    pthread_mutex_unlock(&host_limit_mutex);
}

void host_rate_limit_success(const char *host, unsigned ok_conns) {
    if (host_cap_ignored(host) || ok_conns == 0) return;
    time_t now = monotonic_secs();
    pthread_mutex_lock(&host_limit_mutex);
    HostRateLimitEntry *e = find_active_locked(host, now);
    if (e && ok_conns > e->max_conns) {
        e->max_conns = ok_conns;
        e->updated_at = now;
    }
    pthread_mutex_unlock(&host_limit_mutex);
}
