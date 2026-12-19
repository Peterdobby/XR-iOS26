/* Read-only, fixed-root unified-log exporter for an SSH stdout pipe.
 * Protocol: XR26LOG1; F + u16le(path length) + u64le(size) + path + bytes;
 * E + u32le(file count) + u64le(total bytes). No arbitrary input paths.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PATH_LIMIT 4096
#define FILE_LIMIT 100000U
#define TOTAL_LIMIT (64ULL * 1024ULL * 1024ULL * 1024ULL)
#define DEPTH_LIMIT 32U
#define COPY_BUFFER_BYTES (16U * 1024U)

static uint32_t file_count;
static uint64_t total_bytes;

static int send_bytes(const void *data, size_t length) {
    const unsigned char *cursor = data;
    while (length != 0) {
        ssize_t written = write(STDOUT_FILENO, cursor, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return -1;
        cursor += (size_t)written;
        length -= (size_t)written;
    }
    return 0;
}

static int send_u16(uint16_t value) {
    unsigned char b[2] = {(unsigned char)value, (unsigned char)(value >> 8)};
    return send_bytes(b, sizeof(b));
}

static int send_u32(uint32_t value) {
    unsigned char b[4] = {(unsigned char)value, (unsigned char)(value >> 8),
                          (unsigned char)(value >> 16), (unsigned char)(value >> 24)};
    return send_bytes(b, sizeof(b));
}

static int send_u64(uint64_t value) {
    unsigned char b[8];
    for (unsigned i = 0; i < sizeof(b); ++i) b[i] = (unsigned char)(value >> (8 * i));
    return send_bytes(b, sizeof(b));
}

static int send_file(int parent, const char *name, const char *relative) {
    int fd = openat(parent, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    int result = -1;
    if (fstat(fd, &st) != 0) goto done;
    if (!S_ISREG(st.st_mode) || st.st_size < 0) { errno = EINVAL; goto done; }
    uint64_t size = (uint64_t)st.st_size;
    size_t path_length = strlen(relative);
    if (path_length == 0 || path_length > PATH_LIMIT || path_length > UINT16_MAX ||
        file_count >= FILE_LIMIT || size > TOTAL_LIMIT - total_bytes) {
        errno = EOVERFLOW;
        goto done;
    }
    if (send_bytes("F", 1) != 0 || send_u16((uint16_t)path_length) != 0 ||
        send_u64(size) != 0 || send_bytes(relative, path_length) != 0) goto done;
    /* iOS launchd and SSH processes can have small stacks. Keep this below 64 KiB. */
    unsigned char buffer[COPY_BUFFER_BYTES];
    uint64_t remaining = size;
    while (remaining != 0) {
        size_t wanted = remaining < sizeof(buffer) ? (size_t)remaining : sizeof(buffer);
        ssize_t got = read(fd, buffer, wanted);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { errno = EIO; goto done; }
        if (send_bytes(buffer, (size_t)got) != 0) goto done;
        remaining -= (uint64_t)got;
    }
    ++file_count;
    total_bytes += size;
    result = 0;
done:
    close(fd);
    return result;
}

static int walk(int parent, const char *relative, unsigned depth) {
    if (depth > DEPTH_LIMIT) { errno = ELOOP; return -1; }
    int clone = dup(parent);
    if (clone < 0) return -1;
    DIR *directory = fdopendir(clone);
    if (directory == NULL) {
        close(clone);
        return -1;
    }
    int result = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        const char *name = entry->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        char child[PATH_LIMIT + 1];
        int length = snprintf(child, sizeof(child), "%s/%s", relative, name);
        if (length < 0 || (size_t)length >= sizeof(child)) {
            errno = ENAMETOOLONG;
            result = -1;
            break;
        }
        struct stat st;
        if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) != 0) { result = -1; break; }
        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            int next = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0) { result = -1; break; }
            result = walk(next, child, depth + 1);
            close(next);
        } else if (S_ISREG(st.st_mode)) {
            result = send_file(parent, name, child);
        }
        if (result != 0) break;
        errno = 0;
    }
    if (entry == NULL && errno != 0) result = -1;
    closedir(directory);
    return result;
}

static int export_root(const char *absolute, const char *label) {
    int fd = open(absolute, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    int result = walk(fd, label, 0);
    if (result != 0 && errno == 0) errno = EIO;
    close(fd);
    return result;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1) {
        fputs("xr26_log_export accepts no path arguments\n", stderr);
        return 2;
    }
    if (send_bytes("XR26LOG1", 8) != 0 ||
        export_root("/private/var/db/diagnostics", "diagnostics") != 0 ||
        export_root("/private/var/db/uuidtext", "uuidtext") != 0 ||
        send_bytes("E", 1) != 0 || send_u32(file_count) != 0 ||
        send_u64(total_bytes) != 0) {
        perror("xr26_log_export: export incomplete");
        return 1;
    }
    return 0;
}
