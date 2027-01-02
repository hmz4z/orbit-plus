#ifdef ORBIT_DIAGNOSTIC_LOCKS
#define ORBIT_LOCK_WATCH_IMPL
#endif
#include "orbit.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#define EVENT_LIMIT 64
typedef struct {
    time_t at;
    const char *phase, *provider, *status, *reason;
    unsigned download, attempts;
    int connections, curl_code, result;
    long http_status;
    int64_t received, total;
} Event;
/* All strings below are constants. Never export logs, URLs, paths, titles or raw errors. */
static Event events[EVENT_LIMIT];
static size_t event_count, event_next;
static time_t started;
/* Two tiny last-stage records survive a process/console failure. No queue data,
 * tokens, URLs, arbitrary messages or paths are written to these records. */
static int trace_fd = -1;
static bool trace_path_safe(const char *name) {
    struct stat st;
    if (fstatat(trace_fd, name, &st, AT_SYMLINK_NOFOLLOW)) return errno == ENOENT;
    return S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_size <= 1024;
}
void diagnostics_begin(void) {
    /* Called once, after the instance lock and before workers/API start. */
    trace_fd = orbit.state_fd;
    if (trace_fd < 0) return;
    if (!trace_path_safe("startup-status.json") || !trace_path_safe("startup-previous.json")) {
        trace_fd = -1;
        return;
    }
    if (renameat(trace_fd, "startup-status.json", trace_fd, "startup-previous.json") &&
        errno != ENOENT) {
        trace_fd = -1;
        return;
    }
    (void)fsync(trace_fd);
}
static void trace_write(const Event *e) {
    if (trace_fd < 0 || !trace_path_safe("startup-status.json")) return;
    const char *temp = ".startup-status.tmp";
    /* Recover only our bounded regular temporary file, never follow a link. */
    if (!trace_path_safe(temp)) return;
    if (unlinkat(trace_fd, temp, 0) && errno != ENOENT) return;
    int fd = openat(trace_fd, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    char text[512];
    int length = snprintf(text, sizeof text,
        "{\"schema\":1,\"version\":\"%s\",\"at\":%lld,\"phase\":\"%s\",\"status\":\"%s\",\"result\":%d}\n",
        ORBIT_VERSION, (long long)e->at, e->phase, e->status, e->result);
    bool ok = length > 0 && (size_t)length < sizeof text;
    size_t sent = 0;
    while (ok && sent < (size_t)length) {
        ssize_t count = write(fd, text + sent, (size_t)length - sent);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) ok = false;
        else sent += (size_t)count;
    }
    if (ok && fsync(fd)) ok = false;
    if (close(fd)) ok = false;
    if (ok && !renameat(trace_fd, temp, trace_fd, "startup-status.json"))
        (void)fsync(trace_fd);
    else (void)unlinkat(trace_fd, temp, 0);
    /* Logging is best effort: never make the download state unhealthy. */
}
static const char *allowed(const char *value, const char *const *options, size_t count) {
    for (size_t i = 0; i < count; i++)
        if (!strcmp(value, options[i])) return options[i];
    return "unknown";
}
#define ALLOWED(value, ...) allowed(value, (const char *const[]){__VA_ARGS__}, sizeof((const char *const[]){__VA_ARGS__}) / sizeof(char *))
static const char *reason(const char *error) {
    if (!*error) return "none";
    if (strstr(error, "page instead of")) return "provider-returned-page";
    if (strstr(error, "Source check failed")) return "source-check-failed";
    if (strstr(error, "Source size changed")) return "source-size-changed";
    if (strstr(error, "Source identity") || strstr(error, "Source changed")) return "source-identity-changed";
    if (strstr(error, "Source disabled")) return "source-disabled";
    if (strstr(error, "could not install") || strstr(error, "installation failed") ||
        strstr(error, "can't be installed") || strstr(error, "package installer") ||
        strstr(error, "0x8099"))
        return "install-failed";
    if (strstr(error, "link expired") || strstr(error, "stopped working"))
        return "link-expired";
    if (strstr(error, "space")) return "insufficient-space";
    if (strstr(error, "missing") || strstr(error, "Reconnect")) return "destination-unavailable";
    if (strstr(error, "already exists")) return "destination-exists";
    if (strstr(error, "SHA") || strstr(error, "checksum")) return "checksum-mismatch";
    if (strstr(error, "partial")) return "partial-file-error";
    if (strstr(error, "write") || strstr(error, "persist") || strstr(error, "save")) return "storage-write-failed";
    if (strstr(error, "range") || strstr(error, "Range")) return "range-response-invalid";
    if (strstr(error, "Transfer failed")) return "transfer-failed";
    if (strstr(error, "archive") || strstr(error, "extract")) return "archive-error";
    return "other-error";
}
static Event job_event(const Job *j) {
    Event e = {.at = time(NULL), .provider = "none", .status = "none", .reason = "none"};
    if (!j) return e;
    for (size_t i = 0; i < orbit.job_count; i++)
        if (j == &orbit.jobs[i]) e.download = (unsigned)i + 1;
    e.provider = ALLOWED(j->release.source, "archive", "vikingfile", "akirabox", "datanodes", "1fichier", "link", "custom");
    e.status = ALLOWED(j->status, "queued", "downloading", "verifying", "waiting-extraction", "inspecting", "extracting", "retrying", "paused", "cancelled", "complete", "error");
    e.reason = reason(j->error);
    e.attempts = j->attempts;
    e.connections = j->transfer_connections ? (int)j->transfer_connections :
                    j->segmented ? (int)j->range_count : 1;
    e.received = j->received;
    e.total = j->total;
    return e;
}
void diagnostics_event_locked(const char *phase, const Job *j, long http_status, int curl_code) {
    Event e = job_event(j);
    if (!started) started = e.at;
    e.phase = ALLOWED(phase, "startup", "catalogue-cache", "https", "saved-state", "process-identity", "pairing", "firmware", "listener", "listener-recovery", "download-worker", "launcher", "integrations", "catalogue", "updates", "library", "browser", "tv-app", "artwork", "notification", "ready", "shutdown", "browser-modules", "browser-user-service", "browser-launch", "browser-user-cleanup", "browser-native-identity", "browser-native-identity-cleanup", "browser-native-return", "queued", "pause", "resume", "retry", "cancel", "transfer-start", "transfer-end", "extract-start", "drive-recognised", "stream-install-end", "stream-fallback-direct", "range-fallback-single", "stream-pause", "stream-resume-ok", "stream-resume-fail", "stream-ring", "stream-rate-limit");
    e.http_status = http_status >= 100 && http_status <= 599 ? http_status : 0;
    e.curl_code = curl_code >= 0 && curl_code <= 999 ? curl_code : 0;
    events[event_next] = e;
    event_next = (event_next + 1) % EVENT_LIMIT;
    if (event_count < EVENT_LIMIT) event_count++;
}
void diagnostics_event_result_locked(const char *phase, const Job *j, int result) {
    diagnostics_event_locked(phase, j, 0, 0);
    events[(event_next + EVENT_LIMIT - 1) % EVENT_LIMIT].result = result;
}
#include <stdarg.h>
#if !defined(ORBIT_DESKTOP)
#include <ps4/klog.h>
#endif

#define TRACE_RING_LIMIT 256
#define TRACE_LINE_CAP 240
static char trace_ring[TRACE_RING_LIMIT][TRACE_LINE_CAP];
static size_t trace_ring_count, trace_ring_next;
static pthread_mutex_t trace_ring_lock = PTHREAD_MUTEX_INITIALIZER;

static void format_utc_stamp(time_t when, char out[32]) {
    int64_t unix_sec = (int64_t)when;
    int64_t days = unix_sec >= 0 ? unix_sec / 86400LL : (unix_sec - 86399LL) / 86400LL;
    int64_t rem = unix_sec - days * 86400LL;
    if (rem < 0) rem = 0;
    int hour = (int)(rem / 3600LL);
    int min = (int)((rem % 3600LL) / 60LL);
    int sec = (int)(rem % 60LL);
    int64_t z = days + 719468LL;
    int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    int64_t doe = z - era * 146097LL;
    int64_t yoe = (doe - doe / 1460LL + doe / 36524LL - doe / 146096LL) / 365LL;
    int64_t doy = doe - (365LL * yoe + yoe / 4LL - yoe / 100LL);
    int64_t mp = (5LL * doy + 2LL) / 153LL;
    int64_t day = doy - (153LL * mp + 2LL) / 5LL + 1LL;
    int64_t month = mp < 10LL ? mp + 3LL : mp - 9LL;
    int64_t year = yoe + era * 400LL + (month <= 2LL ? 1LL : 0LL);
    snprintf(out, 32, "%04lld-%02lld-%02lld %02d:%02d:%02d UTC",
             (long long)year, (long long)month, (long long)day, hour, min, sec);
}

static void trace_ring_push(const char *msg) {
    char stamp[32];
    format_utc_stamp(time(NULL), stamp);
    pthread_mutex_lock(&trace_ring_lock);
    snprintf(trace_ring[trace_ring_next], TRACE_LINE_CAP, "[%s] [ORBIT-SVC] %s", stamp, msg);
    trace_ring_next = (trace_ring_next + 1) % TRACE_RING_LIMIT;
    if (trace_ring_count < TRACE_RING_LIMIT) trace_ring_count++;
    pthread_mutex_unlock(&trace_ring_lock);
}

void orbit_trace(const char *format, ...) {
    char line[200];
    va_list args;
    va_start(args, format);
    vsnprintf(line, sizeof line, format, args);
    va_end(args);
    trace_ring_push(line);
#if defined(ORBIT_DESKTOP)
#ifdef ORBIT_TEST
    /* Host tests read the same lines from a file (ORBIT_TEST_TRACE). */
    const char *path = getenv("ORBIT_TEST_TRACE");
    FILE *f = path && *path ? fopen(path, "a") : NULL;
    if (f) {
        fputs(line, f);
        fputc('\n', f);
        fclose(f);
    }
#endif
#else
    klog_printf("[ORBIT-SVC] %s\n", line);
#endif
}
void diagnostics_stage(const char *phase, const char *status, int result) {
    pthread_mutex_lock(&orbit.mutex);
    diagnostics_event_locked(phase, NULL, 0, 0);
    Event *e = &events[(event_next + EVENT_LIMIT - 1) % EVENT_LIMIT];
    e->status = ALLOWED(status, "started", "ok", "error", "skipped", "requested");
    e->result = result;
    trace_write(e);
    pthread_mutex_unlock(&orbit.mutex);
    if (status && !strcmp(status, "error"))
        (void)diagnostics_usb_export_error(phase, "stage-error", result, false);
}
static cJSON *event_json(const Event *e) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "at", (double)e->at);
    if (e->phase) cJSON_AddStringToObject(o, "phase", e->phase);
    cJSON_AddStringToObject(o, "provider", e->provider);
    cJSON_AddStringToObject(o, "status", e->status);
    cJSON_AddStringToObject(o, "reason", e->reason);
    cJSON_AddNumberToObject(o, "download", e->download);
    cJSON_AddNumberToObject(o, "httpStatus", (double)e->http_status);
    cJSON_AddNumberToObject(o, "curlCode", e->curl_code);
    if (!e->download || e->result != 0) cJSON_AddNumberToObject(o, "result", e->result);
    cJSON_AddNumberToObject(o, "attempts", e->attempts);
    cJSON_AddNumberToObject(o, "connections", e->connections);
    cJSON_AddNumberToObject(o, "received", (double)e->received);
    cJSON_AddNumberToObject(o, "total", (double)e->total);
    return o;
}
cJSON *diagnostics_snapshot(void) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "schema", 1);
    cJSON_AddStringToObject(o, "version", ORBIT_VERSION);
    cJSON_AddNumberToObject(o, "generatedAt", (double)time(NULL));
    pthread_mutex_lock(&orbit.mutex);
    cJSON_AddNumberToObject(o, "startedAt", (double)started);
    cJSON_AddStringToObject(o, "platform", orbit.desktop ? "desktop" : "ps4");
    char firmware[16] = "unknown";
    if (orbit.firmware) snprintf(firmware, sizeof firmware, "0x%08x", orbit.firmware);
    cJSON_AddStringToObject(o, "firmware", firmware);
    cJSON_AddStringToObject(o, "loaderVersion", "unknown");
    cJSON *process = cJSON_AddObjectToObject(o, "processIdentity");
    cJSON_AddStringToObject(process, "status", orbit_process_state(orbit.process_identity.state));
    cJSON_AddNumberToObject(process, "originalNameLength", orbit.process_identity.original_length);
    cJSON_AddNumberToObject(process, "currentNameLength", orbit.process_identity.current_length);
    cJSON_AddNumberToObject(process, "nativeResult", orbit.process_identity.native_result);
    cJSON_AddBoolToObject(o, "stateHealthy", !orbit.state_failed);
    cJSON_AddBoolToObject(o, "queueBackupCreated", orbit.queue_backup_created);
    cJSON_AddNumberToObject(o, "catalogueRevision", orbit.catalog_revision);
    cJSON *launcher = cJSON_AddObjectToObject(o, "launcher");
    cJSON_AddStringToObject(launcher, "status", ALLOWED(orbit.launcher_status, "ready", "error", "checking", "not-included"));
    cJSON_AddStringToObject(launcher, "method", ALLOWED(orbit.launcher_registration_method, "title-directory", "app-scan", "not-needed"));
    cJSON_AddBoolToObject(launcher, "hasError", !!*orbit.launcher_error);
    cJSON *downloads = cJSON_AddArrayToObject(o, "downloads");
    for (size_t i = 0; i < orbit.job_count; i++) {
        if (!*orbit.jobs[i].id) continue;
        Event e = job_event(&orbit.jobs[i]);
        cJSON *entry = event_json(&e);
        const Job *j = &orbit.jobs[i];
        cJSON *writer = cJSON_AddObjectToObject(entry, "writer");
        cJSON_AddNumberToObject(writer, "peakBufferedBytes", (double)j->transfer_stats.peak_buffered);
        cJSON_AddNumberToObject(writer, "writeCalls", (double)j->transfer_stats.write_calls);
        cJSON_AddNumberToObject(writer, "syncCalls", (double)j->transfer_stats.sync_calls);
        cJSON_AddNumberToObject(writer, "bufferWaitSeconds", j->transfer_stats.buffer_wait_seconds);
        cJSON_AddNumberToObject(writer, "writeSeconds", j->transfer_stats.write_seconds);
        cJSON_AddNumberToObject(writer, "syncSeconds", j->transfer_stats.sync_seconds);
        cJSON_AddItemToArray(downloads, entry);
    }
    cJSON *recent = cJSON_AddArrayToObject(o, "events");
    for (size_t i = 0; i < event_count; i++)
        cJSON_AddItemToArray(recent, event_json(&events[(event_next + EVENT_LIMIT - event_count + i) % EVENT_LIMIT]));
    pthread_mutex_unlock(&orbit.mutex);
    cJSON_AddNumberToObject(o, "eventLimit", EVENT_LIMIT);
    cJSON_AddItemToObject(o, "storage", storage_diagnostics());
    return o;
}

/* A short word (a version, a stage, a language), never free text. */
static bool short_word(const char *value) {
    size_t n = strlen(value);
    return n && n <= 32 && strspn(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .-_") == n;
}
/* The last start's final stage, as diagnostics_begin kept it: shows how a crashed session ended.
 * Rebuilt from the fields trace_write writes, so nothing else in the file reaches the report. */
static cJSON *previous_start(void) {
    if (orbit.state_fd < 0) return NULL;
    struct stat st;
    if (fstatat(orbit.state_fd, "startup-previous.json", &st, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_size > 1024)
        return NULL;
    int fd = openat(orbit.state_fd, "startup-previous.json", O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    char text[1025];
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0) return NULL;
    text[n] = 0;
    cJSON *saved = cJSON_Parse(text), *o = NULL;
    const char *phase = json_text(saved, "phase"), *status = json_text(saved, "status");
    if (cJSON_IsObject(saved) && short_word(phase) && short_word(status)) {
        o = cJSON_CreateObject();
        static const char *const numbers[] = {"schema", "at", "result"};
        for (size_t i = 0; i < sizeof numbers / sizeof *numbers; i++) {
            const cJSON *value = cJSON_GetObjectItemCaseSensitive(saved, numbers[i]);
            if (cJSON_IsNumber(value)) cJSON_AddNumberToObject(o, numbers[i], value->valuedouble);
        }
        if (short_word(json_text(saved, "version"))) cJSON_AddStringToObject(o, "version", json_text(saved, "version"));
        cJSON_AddStringToObject(o, "phase", phase);
        cJSON_AddStringToObject(o, "status", status);
    }
    cJSON_Delete(saved);
    return o;
}
/* What a client says about itself: short words only, never free text. */
static cJSON *client_info(const cJSON *input) {
    cJSON *o = cJSON_CreateObject();
    static const char *const keys[] = {"app", "version", "language", "interface"};
    for (size_t i = 0; i < sizeof keys / sizeof *keys; i++) {
        const char *value = json_text(cJSON_GetObjectItemCaseSensitive(input, "client"), keys[i]);
        if (short_word(value)) cJSON_AddStringToObject(o, keys[i], value);
    }
    return o;
}
/* Saves the report as readable JSON on a drive, for a bug report: the requested drive, else the
 * first external one, else internal storage. 0 with the path, or an HTTP status. */
int diagnostics_export(const cJSON *input, cJSON **result, char *error, size_t cap) {
    Storage drives[ORBIT_MAX_STORAGE];
    size_t n = storage_list(drives);
    const char *wanted = json_text(input, "storageId");
    const Storage *drive = NULL;
    for (size_t i = 0; i < n && !drive; i++)
        if (*wanted ? !strcmp(drives[i].id, wanted) : drives[i].external) drive = &drives[i];
    if (!drive && !*wanted && n) drive = &drives[n - 1];
    if (!drive) {
        copy_text(error, cap, *wanted ? "That drive is unavailable. Connect it or choose another."
                                      : "Connect a writable drive to your PS4.");
        return 409;
    }
    char folder[600], path[700], stamp[48], name[64];
    snprintf(folder, sizeof folder, "%s/orbit-diagnostics", drive->root);
    int dir = mkdir(folder, 0755) && errno != EEXIST ? -1 : open(folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dir < 0) {
        copy_text(error, cap, "Could not save the diagnostic report on that drive.");
        return 503;
    }
    time_t now = time(NULL);
    struct tm utc;
    gmtime_r(&now, &utc);
    strftime(stamp, sizeof stamp, "orbit-diagnostics-%Y%m%d-%H%M%S", &utc);
    cJSON *report = cJSON_CreateObject();
    cJSON_AddStringToObject(report, "report", "orbit-diagnostics");
    cJSON *excluded = cJSON_AddArrayToObject(report, "excludes");
    static const char *const never[] = {"game titles", "download links", "file paths", "passwords", "tokens"};
    for (size_t i = 0; i < sizeof never / sizeof *never; i++)
        cJSON_AddItemToArray(excluded, cJSON_CreateString(never[i]));
    cJSON_AddItemToObject(report, "client", client_info(input));
    cJSON *previous = previous_start();
    if (previous) cJSON_AddItemToObject(report, "previousStart", previous);
    cJSON_AddItemToObject(report, "service", diagnostics_snapshot());
    char *text = cJSON_Print(report);
    cJSON_Delete(report);
    /* Two saves in the same second each get their own file. */
    int fd = -1;
    for (int copy = 1; text && fd < 0 && copy <= 9; copy++) {
        if (copy == 1) snprintf(name, sizeof name, "%s.txt", stamp);
        else snprintf(name, sizeof name, "%s-%d.txt", stamp, copy);
        fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
        if (fd < 0 && errno != EEXIST) break;
    }
    size_t length = text ? strlen(text) : 0, sent = 0;
    bool ok = fd >= 0;
    while (ok && sent < length) {
        ssize_t count = write(fd, text + sent, length - sent);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) ok = false;
        else sent += (size_t)count;
    }
    if (fd >= 0) {
        if (ok && fsync(fd)) ok = false;
        if (close(fd)) ok = false;
        if (!ok) unlinkat(dir, name, 0);
    }
    close(dir);
    free(text);
    if (!ok) {
        copy_text(error, cap, "Could not save the diagnostic report on that drive.");
        return 503;
    }
    snprintf(path, sizeof path, "%s/%s", folder, name);
    *result = cJSON_CreateObject();
    cJSON_AddStringToObject(*result, "path", path);
    cJSON_AddStringToObject(*result, "storageId", drive->id);
    cJSON_AddStringToObject(*result, "label", drive->label);
    return 0;
}

/* Automatic USB error log export: writes sanitized diagnostics + trace/startup logs
 * to /mnt/usb<N>/orbit-logs/ if a writable USB drive is inserted. Never writes to
 * internal storage and never exports game titles, download links, paths or tokens. */
#define USB_EXPORT_DIR_NAME "orbit-logs"
#define USB_EXPORT_MAX_COPY (128 * 1024)
#define USB_EVENTS_MAX_BYTES (256 * 1024)
#define USB_EXPORT_DEBOUNCE_SEC 5

static pthread_mutex_t usb_export_lock = PTHREAD_MUTEX_INITIALIZER;
static char usb_last_trigger[48];
static char usb_last_detail[48];
static int usb_last_code;
static time_t usb_last_mono;

static void sanitize_token(const char *src, char *dst, size_t cap, const char *fallback) {
    if (!cap) return;
    size_t j = 0;
    if (src) {
        for (size_t i = 0; src[i] && j + 1 < cap; i++) {
            unsigned char c = (unsigned char)src[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ' ')
                dst[j++] = (char)c;
        }
    }
    dst[j] = 0;
    if (!j && fallback) copy_text(dst, cap, fallback);
}

static int usb_write_all(int fd, const unsigned char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static bool usb_probe_mount(const char *root, bool check_mnt, dev_t *dev_out) {
    struct stat st, opened;
    struct statvfs vfs;
    if (!root || !*root) return false;
    if (lstat(root, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (statvfs(root, &vfs) != 0 || (vfs.f_flag & ST_RDONLY)) return false;
    if (check_mnt) {
        struct stat mnt;
        if (stat("/mnt", &mnt) != 0 || st.st_dev == mnt.st_dev) return false;
    }
    int fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) return false;
    bool ok = fstat(fd, &opened) == 0 && S_ISDIR(opened.st_mode) &&
              opened.st_dev == st.st_dev && opened.st_ino == st.st_ino;
    close(fd);
    if (ok && dev_out) *dev_out = st.st_dev;
    return ok;
}

static bool usb_find_inserted(char *out, size_t cap, dev_t *dev_out) {
#ifdef ORBIT_DESKTOP
    const char *dir = getenv("ORBIT_TEST_USB_DIR");
    if (dir && *dir && usb_probe_mount(dir, false, dev_out)) {
        copy_text(out, cap, dir);
        return true;
    }
    return false;
#else
    for (int i = 0; i < 8; i++) {
        char candidate[32];
        snprintf(candidate, sizeof candidate, "/mnt/usb%d", i);
        if (usb_probe_mount(candidate, true, dev_out)) {
            copy_text(out, cap, candidate);
            return true;
        }
    }
    return false;
#endif
}

static int usb_write_atomic(const char *dst_path, dev_t expected_dev, const char *data, size_t len) {
    char tmp_path[768];
    if (snprintf(tmp_path, sizeof tmp_path, "%s.tmp", dst_path) >= (int)sizeof tmp_path) return -1;
    unlink(tmp_path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_dev != expected_dev) {
        close(fd);
        unlink(tmp_path);
        return -1;
    }
    int rc = usb_write_all(fd, (const unsigned char *)data, len);
    if (rc == 0 && fsync(fd) != 0) rc = -1;
    if (close(fd) != 0) rc = -1;
    if (rc != 0 || rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

static int usb_copy_tail(const char *src_path, const char *dst_path, dev_t expected_dev, size_t max_bytes) {
    int in = open(src_path, O_RDONLY | O_NOFOLLOW);
    if (in < 0) return -1;
    struct stat st;
    if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(in);
        return -1;
    }
    off_t skip = 0;
    if ((size_t)st.st_size > max_bytes) {
        skip = st.st_size - (off_t)max_bytes;
        if (lseek(in, skip, SEEK_SET) < 0) {
            close(in);
            return -1;
        }
    }
    char tmp_path[768];
    if (snprintf(tmp_path, sizeof tmp_path, "%s.tmp", dst_path) >= (int)sizeof tmp_path) {
        close(in);
        return -1;
    }
    unlink(tmp_path);
    int out = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (out < 0) {
        close(in);
        return -1;
    }
    struct stat dst_st;
    if (fstat(out, &dst_st) != 0 || dst_st.st_dev != expected_dev) {
        close(out);
        unlink(tmp_path);
        close(in);
        return -1;
    }
    unsigned char buf[16384];
    int rc = 0;
    if (skip > 0) {
        const char *hdr = "[truncated to latest log tail]\n";
        rc = usb_write_all(out, (const unsigned char *)hdr, strlen(hdr));
    }
    while (rc == 0) {
        ssize_t n = read(in, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { rc = -1; break; }
        if (n == 0) break;
        rc = usb_write_all(out, buf, (size_t)n);
    }
    close(in);
    if (rc == 0 && fsync(out) != 0) rc = -1;
    if (close(out) != 0) rc = -1;
    if (rc != 0 || rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

static int usb_write_trace_ring(const char *dst_path, dev_t expected_dev) {
    char *buf = malloc(TRACE_RING_LIMIT * (TRACE_LINE_CAP + 2));
    if (!buf) return -1;
    size_t used = 0;
    pthread_mutex_lock(&trace_ring_lock);
    for (size_t i = 0; i < trace_ring_count; i++) {
        const char *line = trace_ring[(trace_ring_next + TRACE_RING_LIMIT - trace_ring_count + i) % TRACE_RING_LIMIT];
        size_t n = strlen(line);
        memcpy(buf + used, line, n);
        used += n;
        buf[used++] = '\n';
    }
    pthread_mutex_unlock(&trace_ring_lock);
    int rc = used ? usb_write_atomic(dst_path, expected_dev, buf, used) : -1;
    free(buf);
    return rc;
}

bool diagnostics_usb_export_error(const char *trigger, const char *detail, int code, bool force) {
    struct timespec mono = {0};
    clock_gettime(CLOCK_MONOTONIC, &mono);

    char clean_trigger[48], clean_detail[48];
    sanitize_token(trigger, clean_trigger, sizeof clean_trigger, "service");
    sanitize_token(detail, clean_detail, sizeof clean_detail, "error");

    pthread_mutex_lock(&usb_export_lock);
    if (!force && usb_last_mono > 0 && mono.tv_sec >= usb_last_mono &&
        mono.tv_sec - usb_last_mono < USB_EXPORT_DEBOUNCE_SEC &&
        code == usb_last_code &&
        !strcmp(usb_last_trigger, clean_trigger) &&
        !strcmp(usb_last_detail, clean_detail)) {
        pthread_mutex_unlock(&usb_export_lock);
        return false;
    }

    char usb_root[512] = "";
    dev_t usb_dev = 0;
    if (!usb_find_inserted(usb_root, sizeof usb_root, &usb_dev)) {
        pthread_mutex_unlock(&usb_export_lock);
        return false;
    }

    char folder[640];
    if (snprintf(folder, sizeof folder, "%s/%s", usb_root, USB_EXPORT_DIR_NAME) >= (int)sizeof folder) {
        pthread_mutex_unlock(&usb_export_lock);
        return false;
    }
    if (mkdir(folder, 0755) != 0 && errno != EEXIST) {
        pthread_mutex_unlock(&usb_export_lock);
        return false;
    }
    struct stat dir_st;
    if (lstat(folder, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode) || dir_st.st_dev != usb_dev) {
        pthread_mutex_unlock(&usb_export_lock);
        return false;
    }

    bool exported = false;
    char dst[768], src[768];
    char stamp[32];
    format_utc_stamp(time(NULL), stamp);

    /* 1. Append sanitized event line to error-events.log */
    if (snprintf(dst, sizeof dst, "%s/error-events.log", folder) < (int)sizeof dst) {
        struct stat st;
        int flags = O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW;
        bool safe = true;
        if (lstat(dst, &st) == 0) {
            if (!S_ISREG(st.st_mode) || st.st_dev != usb_dev) safe = false;
            else if (st.st_size > USB_EVENTS_MAX_BYTES) flags |= O_TRUNC;
        }
        if (safe) {
            int fd = open(dst, flags, 0644);
            if (fd >= 0) {
                if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_dev == usb_dev) {
                    char fw[16] = "unknown";
                    if (orbit.firmware) snprintf(fw, sizeof fw, "0x%08x", orbit.firmware);
                    char line[320];
                    int n = snprintf(line, sizeof line,
                                     "[%s] v%s fw=%s trigger=%s detail=%s code=%d\n",
                                     stamp, ORBIT_VERSION, fw, clean_trigger, clean_detail, code);
                    if (n > 0 && (size_t)n < sizeof line &&
                        usb_write_all(fd, (const unsigned char *)line, (size_t)n) == 0) {
                        (void)fsync(fd);
                        exported = true;
                    }
                }
                close(fd);
            }
        }
    }

    /* 2. Write latest sanitized JSON diagnostic report */
    if (snprintf(dst, sizeof dst, "%s/error-report-latest.json", folder) < (int)sizeof dst) {
        cJSON *report = cJSON_CreateObject();
        cJSON_AddStringToObject(report, "report", "orbit-error-usb-export");
        cJSON *excluded = cJSON_AddArrayToObject(report, "excludes");
        static const char *const never[] = {"game titles", "download links", "file paths", "passwords", "tokens"};
        for (size_t i = 0; i < sizeof never / sizeof *never; i++)
            cJSON_AddItemToArray(excluded, cJSON_CreateString(never[i]));
        cJSON_AddStringToObject(report, "trigger", clean_trigger);
        cJSON_AddStringToObject(report, "detail", clean_detail);
        cJSON_AddNumberToObject(report, "code", code);
        cJSON_AddStringToObject(report, "exportedAt", stamp);
        cJSON *previous = previous_start();
        if (previous) cJSON_AddItemToObject(report, "previousStart", previous);
        cJSON_AddItemToObject(report, "service", diagnostics_snapshot());
        char *text = cJSON_Print(report);
        cJSON_Delete(report);
        if (text) {
            if (usb_write_atomic(dst, usb_dev, text, strlen(text)) == 0) exported = true;
            free(text);
        }
    }

    /* 3. Dump recent in-memory orbit_trace lines */
    if (snprintf(dst, sizeof dst, "%s/service-trace.log", folder) < (int)sizeof dst) {
        if (usb_write_trace_ring(dst, usb_dev) == 0) exported = true;
    }

    /* 4. Copy starter.log and native-startup.log if present */
    if (orbit.state_dir[0] &&
        snprintf(src, sizeof src, "%s/starter.log", orbit.state_dir) < (int)sizeof src &&
        snprintf(dst, sizeof dst, "%s/starter.log", folder) < (int)sizeof dst) {
        if (usb_copy_tail(src, dst, usb_dev, 64 * 1024) == 0) exported = true;
    }
    if (snprintf(dst, sizeof dst, "%s/native-startup.log", folder) < (int)sizeof dst) {
        static const char *const tv_log_fmts[] = {
            "%s/mnt/sandbox/ORBP00001_000/download0/orbit-store/native-startup.log",
            "%s/mnt/sandbox/download/ORBP00001/orbit-store/native-startup.log",
            "%s/user/download/ORBP00001/orbit-store/native-startup.log",
        };
        for (size_t i = 0; i < sizeof tv_log_fmts / sizeof tv_log_fmts[0]; i++) {
            if (snprintf(src, sizeof src, tv_log_fmts[i], orbit.system_root) < (int)sizeof src &&
                usb_copy_tail(src, dst, usb_dev, USB_EXPORT_MAX_COPY) == 0) {
                exported = true;
                break;
            }
        }
    }

    if (exported) {
        usb_last_mono = mono.tv_sec;
        copy_text(usb_last_trigger, sizeof usb_last_trigger, clean_trigger);
        copy_text(usb_last_detail, sizeof usb_last_detail, clean_detail);
        usb_last_code = code;
    }
    pthread_mutex_unlock(&usb_export_lock);
    return exported;
}

#ifdef ORBIT_DIAGNOSTIC_LOCKS
/* See orbit.h. A small table, guarded by its own lock, of which line holds
 * each lock and which line last waited for it. */
#define WATCHED 96
typedef struct {
    pthread_mutex_t *lock;
    const char *holder, *waiter;
    double since, reported;
    unsigned waiting;
} Watched;
static Watched watched[WATCHED];
static pthread_mutex_t watch_lock = PTHREAD_MUTEX_INITIALIZER;
static double watch_now(void) {
    struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}
static Watched *entry(pthread_mutex_t *m) {
    Watched *free_slot = NULL;
    for (size_t i = 0; i < WATCHED; ++i) {
        if (watched[i].lock == m) return &watched[i];
        if (!watched[i].lock && !free_slot) free_slot = &watched[i];
    }
    if (free_slot) { memset(free_slot, 0, sizeof *free_slot); free_slot->lock = m; }
    return free_slot;
}
static void held(pthread_mutex_t *m, const char *site) {
    pthread_mutex_lock(&watch_lock);
    Watched *w = entry(m);
    if (w) { w->holder = site; w->since = watch_now(); w->reported = 0; }
    pthread_mutex_unlock(&watch_lock);
}
static void released(pthread_mutex_t *m) {
    pthread_mutex_lock(&watch_lock);
    Watched *w = entry(m);
    if (w) w->holder = NULL;
    pthread_mutex_unlock(&watch_lock);
}
static void waiting(pthread_mutex_t *m, const char *site, int change) {
    pthread_mutex_lock(&watch_lock);
    Watched *w = entry(m);
    if (w) { if (change > 0) { w->waiter = site; w->waiting++; } else if (w->waiting) w->waiting--; }
    pthread_mutex_unlock(&watch_lock);
}
int orbit_watch_lock(pthread_mutex_t *m, const char *site) {
    if (!pthread_mutex_trylock(m)) { held(m, site); return 0; }
    waiting(m, site, 1);
    int rc = pthread_mutex_lock(m);
    waiting(m, site, -1);
    if (!rc) held(m, site);
    return rc;
}
int orbit_watch_trylock(pthread_mutex_t *m, const char *site) {
    int rc = pthread_mutex_trylock(m);
    if (!rc) held(m, site);
    return rc;
}
int orbit_watch_unlock(pthread_mutex_t *m) {
    released(m);
    return pthread_mutex_unlock(m);
}
int orbit_watch_wait(pthread_cond_t *c, pthread_mutex_t *m, const char *site) {
    released(m);
    int rc = pthread_cond_wait(c, m);
    held(m, site);
    return rc;
}
int orbit_watch_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *t, const char *site) {
    released(m);
    int rc = pthread_cond_timedwait(c, m, t);
    held(m, site);
    return rc;
}
static void *watcher(void *unused) {
    (void)unused;
    for (;;) {
        sleep(3);
        double now = watch_now();
        pthread_mutex_lock(&watch_lock);
        for (size_t i = 0; i < WATCHED; ++i) {
            Watched *w = &watched[i];
            if (!w->lock || !w->holder || now - w->since < 8) continue;
            /* Again at 30 s and two minutes, then every ten minutes. */
            double age = now - w->since;
            double next = !w->reported ? 8 : w->reported < 30 ? 30 : w->reported < 120 ? 120 : w->reported + 600;
            if (age < next) continue;
            w->reported = age;
            orbit_trace("lock %p held %.0f s at %s; %u waiting, last at %s", (void *)w->lock, age,
                        w->holder, w->waiting, w->waiter ? w->waiter : "-");
        }
        pthread_mutex_unlock(&watch_lock);
    }
    return NULL;
}
void orbit_watch_start(void) {
    pthread_t thread;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 64 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (!pthread_create(&thread, &attr, watcher, NULL)) orbit_trace("lock watch on");
    pthread_attr_destroy(&attr);
}
#endif
