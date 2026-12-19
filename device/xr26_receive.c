/* Receive a signed XR26 helper on writable Data without relying on cat/scp. */
#define _DARWIN_C_SOURCE 1
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
typedef CC_SHA256_CTX xr_sha_ctx;
#define xr_sha_init CC_SHA256_Init
#define xr_sha_update CC_SHA256_Update
#define xr_sha_final CC_SHA256_Final
#else
#include <openssl/sha.h>
typedef SHA256_CTX xr_sha_ctx;
#define xr_sha_init SHA256_Init
#define xr_sha_update SHA256_Update
#define xr_sha_final SHA256_Final
#endif

#ifndef XR26_RECEIVE_PARENT
#define XR26_RECEIVE_PARENT "/private/var/root"
#endif
#ifndef XR26_RECEIVE_DIRNAME
#define XR26_RECEIVE_DIRNAME "xr26_tools"
#endif

#define MAX_RECEIVE_BYTES (256ULL * 1024ULL * 1024ULL)
#define HASH_BYTES 32

static int error(const char *message) {
    fprintf(stderr, "xr26_receive: %s\n", message);
    return 1;
}

static int system_error(const char *message) {
    fprintf(stderr, "xr26_receive: %s: %s\n", message, strerror(errno));
    return 1;
}

static int valid_name(const char *name) {
    size_t length = strlen(name);
    if (length < 6 || length > 96 || strncmp(name, "xr26_", 5) != 0) return 0;
    for (size_t i = 0; i < length; ++i) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_')) return 0;
    }
    return 1;
}

static int parse_hash(const char *value, unsigned char out[HASH_BYTES]) {
    if (strlen(value) != HASH_BYTES * 2) return -1;
    for (size_t i = 0; i < HASH_BYTES; ++i) {
        unsigned int byte;
        if (sscanf(value + i * 2, "%2x", &byte) != 1) return -1;
        out[i] = (unsigned char)byte;
    }
    for (size_t i = 0; i < HASH_BYTES * 2; ++i) {
        char c = value[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -1;
    }
    return 0;
}

static int file_hash_at(int dirfd, const char *name, unsigned char hash[HASH_BYTES],
                        uint64_t *length) {
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 1 : -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        if (!errno) errno = EINVAL;
        close(fd);
        return -1;
    }
    xr_sha_ctx context;
    xr_sha_init(&context);
    unsigned char buffer[65536];
    uint64_t count = 0;
    for (;;) {
        ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); return -1; }
        if (n == 0) break;
        xr_sha_update(&context, buffer, (unsigned int)n);
        count += (uint64_t)n;
    }
    xr_sha_final(hash, &context);
    if (close(fd)) return -1;
    *length = count;
    return 0;
}

static int write_all(int fd, const unsigned char *data, size_t length) {
    while (length) {
        ssize_t written = write(fd, data, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return -1;
        data += written;
        length -= (size_t)written;
    }
    return 0;
}

/* Open every path component with O_NOFOLLOW, including the Data parent. */
static int open_parent_no_symlinks(const char *path) {
    if (path[0] != '/') { errno = EINVAL; return -1; }
    int current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (current < 0) return -1;
    const char *cursor = path;
    while (*cursor) {
        while (*cursor == '/') ++cursor;
        if (!*cursor) break;
        const char *end = cursor;
        while (*end && *end != '/') ++end;
        size_t length = (size_t)(end - cursor);
        if (length == 0 || length > NAME_MAX ||
            (length == 1 && cursor[0] == '.') ||
            (length == 2 && cursor[0] == '.' && cursor[1] == '.')) {
            close(current); errno = EINVAL; return -1;
        }
        char name[NAME_MAX + 1];
        memcpy(name, cursor, length);
        name[length] = 0;
        int next = openat(current, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(current);
        if (next < 0) return -1;
        current = next;
        cursor = end;
    }
    return current;
}

static int open_target_directory(void) {
    int parent = open_parent_no_symlinks(XR26_RECEIVE_PARENT);
    if (parent < 0) return -1;
    struct stat st;
    if (fstat(parent, &st)) { close(parent); return -1; }
#ifndef XR26_RECEIVE_TEST_ALLOW_NONROOT
    if (st.st_uid != 0 || (st.st_mode & 022)) {
        close(parent); errno = EPERM; return -1;
    }
#endif
    int created = mkdirat(parent, XR26_RECEIVE_DIRNAME, 0700) == 0;
    if (!created && errno != EEXIST) { close(parent); return -1; }
    int directory = openat(parent, XR26_RECEIVE_DIRNAME,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(parent);
    if (directory < 0) return -1;
    if (created && (fchmod(directory, 0700) || fsync(directory))) {
        close(directory); return -1;
    }
    if (fstat(directory, &st)) { close(directory); return -1; }
    if (!S_ISDIR(st.st_mode) || (st.st_mode & 0777) != 0700) {
        close(directory); errno = EPERM; return -1;
    }
#ifndef XR26_RECEIVE_TEST_ALLOW_NONROOT
    if (st.st_uid != 0) { close(directory); errno = EPERM; return -1; }
#endif
    return directory;
}

int main(int argc, char **argv) {
    if (argc != 5 || !valid_name(argv[1]))
        return error("usage: xr26_receive xr26_BASENAME NEW_SHA256 BYTE_COUNT OLD_SHA256|-");
    unsigned char expected[HASH_BYTES], old_expected[HASH_BYTES];
    if (parse_hash(argv[2], expected)) return error("invalid expected SHA-256");
    int old_allowed = strcmp(argv[4], "-") != 0;
    if (old_allowed && parse_hash(argv[4], old_expected)) return error("invalid old SHA-256");
    errno = 0;
    char *end = NULL;
    unsigned long long requested = strtoull(argv[3], &end, 10);
    if (errno || !end || *end || !argv[3][0] || requested > MAX_RECEIVE_BYTES)
        return error("invalid byte count");
    uint64_t expected_size = (uint64_t)requested;

    int dirfd = open_target_directory();
    if (dirfd < 0) return system_error("cannot open safe Data tools directory");
    unsigned char current[HASH_BYTES];
    uint64_t current_size = 0;
    int current_state = file_hash_at(dirfd, argv[1], current, &current_size);
    if (current_state < 0) { close(dirfd); return system_error("unsafe or unreadable target"); }
    int reused = current_state == 0 && current_size == expected_size &&
                 memcmp(current, expected, HASH_BYTES) == 0;
    if (!reused && ((current_state == 0 && (!old_allowed || memcmp(current, old_expected, HASH_BYTES))) ||
                    (current_state == 1 && old_allowed))) {
        close(dirfd);
        return error("target is absent or does not match the expected old SHA-256");
    }

    char stage[160] = {0};
    int stagefd = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        snprintf(stage, sizeof(stage), ".%s.xr26-%ld-%08x", argv[1], (long)getpid(), arc4random());
        stagefd = openat(dirfd, stage, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (stagefd >= 0) break;
        if (errno != EEXIST) { close(dirfd); return system_error("cannot create exclusive staging file"); }
    }
    if (stagefd < 0) { close(dirfd); return error("staging name collision"); }
    int result = 1;
    xr_sha_ctx context;
    xr_sha_init(&context);
    unsigned char buffer[65536], actual[HASH_BYTES];
    uint64_t received = 0;
    while (received < expected_size) {
        size_t want = (size_t)(expected_size - received);
        if (want > sizeof(buffer)) want = sizeof(buffer);
        ssize_t n = read(STDIN_FILENO, buffer, want);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { result = system_error("stdin read failed"); goto cleanup; }
        if (n == 0) { result = error("stdin ended before the expected byte count"); goto cleanup; }
        if (write_all(stagefd, buffer, (size_t)n)) {
            result = system_error("staging write failed"); goto cleanup;
        }
        xr_sha_update(&context, buffer, (unsigned int)n);
        received += (uint64_t)n;
    }
    for (;;) {
        ssize_t extra = read(STDIN_FILENO, buffer, 1);
        if (extra < 0 && errno == EINTR) continue;
        if (extra < 0) { result = system_error("stdin final read failed"); goto cleanup; }
        if (extra != 0) { result = error("stdin contains trailing bytes"); goto cleanup; }
        break;
    }
    xr_sha_final(actual, &context);
    if (memcmp(actual, expected, HASH_BYTES)) {
        result = error("received SHA-256 mismatch"); goto cleanup;
    }
    if (fchmod(stagefd, 0755) || fsync(stagefd)) {
        result = system_error("cannot sync staged executable"); goto cleanup;
    }
    if (close(stagefd)) { stagefd = -1; result = system_error("cannot close staged executable"); goto cleanup; }
    stagefd = -1;
    if (reused) {
        if (unlinkat(dirfd, stage, 0)) { result = system_error("cannot remove redundant stage"); goto cleanup; }
        stage[0] = 0;
    } else {
        if (current_state == 0) {
            char backup[128];
            snprintf(backup, sizeof(backup), "%s.xr26-prev", argv[1]);
            unsigned char backup_hash[HASH_BYTES], rechecked[HASH_BYTES];
            uint64_t backup_size, rechecked_size;
            int backup_state = file_hash_at(dirfd, backup, backup_hash, &backup_size);
            if (backup_state < 0) { result = system_error("unsafe or unreadable backup"); goto cleanup; }
            if (backup_state == 0 && (backup_size != current_size ||
                                      memcmp(backup_hash, old_expected, HASH_BYTES))) {
                result = error("existing backup does not match expected old SHA-256"); goto cleanup;
            }
            if (backup_state == 1 && linkat(dirfd, argv[1], dirfd, backup, 0)) {
                result = system_error("cannot preserve verified old executable"); goto cleanup;
            }
            if (fsync(dirfd)) { result = system_error("cannot sync backup directory"); goto cleanup; }
            if (file_hash_at(dirfd, argv[1], rechecked, &rechecked_size) ||
                rechecked_size != current_size || memcmp(rechecked, old_expected, HASH_BYTES)) {
                result = error("target changed during receive"); goto cleanup;
            }
        }
        if (renameat(dirfd, stage, dirfd, argv[1])) {
            result = system_error("atomic install failed"); goto cleanup;
        }
        stage[0] = 0;
        if (fsync(dirfd)) { result = system_error("cannot sync destination directory"); goto cleanup; }
    }
    uint64_t readback_size;
    unsigned char readback_hash[HASH_BYTES];
    if (file_hash_at(dirfd, argv[1], readback_hash, &readback_size) ||
        readback_size != expected_size || memcmp(readback_hash, expected, HASH_BYTES)) {
        result = error("installed file readback SHA-256 mismatch"); goto cleanup;
    }
    printf("XR26_RECEIVE_OK %s %" PRIu64 " %s\n", argv[2], expected_size,
           reused ? "reused" : "written");
    result = 0;
cleanup:
    if (stagefd >= 0) close(stagefd);
    if (stage[0]) unlinkat(dirfd, stage, 0);
    close(dirfd);
    return result;
}
