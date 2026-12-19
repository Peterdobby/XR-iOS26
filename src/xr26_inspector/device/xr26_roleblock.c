/* Read or update one hash-pinned APFS volume superblock on an XR maintenance ramdisk. */
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BLOCK_SIZE 4096
#define ROLE_OFFSET 0x3c4
#define NAME_OFFSET 0x2c0
#ifndef XR26_ROLEBLOCK_DEVICE
#define XR26_ROLEBLOCK_DEVICE "/dev/rdisk0s1"
#endif

static uint64_t fletcher64(const unsigned char *block) {
    uint64_t first = 0;
    uint64_t second = 0;
    for (size_t offset = 8; offset < BLOCK_SIZE; offset += 4) {
        uint32_t word;
        memcpy(&word, block + offset, sizeof(word));
        first = (first + word) % UINT64_C(0xffffffff);
        second = (second + first) % UINT64_C(0xffffffff);
    }
    uint64_t low = UINT64_C(0xffffffff) - ((first + second) % UINT64_C(0xffffffff));
    uint64_t high = UINT64_C(0xffffffff) - ((first + low) % UINT64_C(0xffffffff));
    return (high << 32) | low;
}

static int parse_block(const char *value, uint64_t *block_number) {
    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(value, &end, 10);
    if (errno || !value[0] || !end || *end || parsed > UINT64_MAX / BLOCK_SIZE) return -1;
    *block_number = parsed;
    return 0;
}

static int read_exact(int fd, unsigned char *buffer, uint64_t block_number) {
    off_t offset = (off_t)(block_number * BLOCK_SIZE);
    return pread(fd, buffer, BLOCK_SIZE, offset) == BLOCK_SIZE ? 0 : -1;
}

static int print_range(const char *first, const char *length) {
    uint64_t start, count;
    if (parse_block(first, &start) || parse_block(length, &count) ||
        !count || count > 4096 || start > (uint64_t)INT64_MAX / BLOCK_SIZE - (count - 1)) return 2;
    int fd = open(XR26_ROLEBLOCK_DEVICE, O_RDONLY);
    if (fd < 0) { perror("open raw APFS container"); return 3; }
    unsigned char block[BLOCK_SIZE];
    for (uint64_t index = 0; index < count; index++) {
        if (read_exact(fd, block, start + index)) {
            perror("read APFS range"); close(fd); return 4;
        }
        size_t written = 0;
        while (written < BLOCK_SIZE) {
            ssize_t amount = write(STDOUT_FILENO, block + written, BLOCK_SIZE - written);
            if (amount < 0 && errno == EINTR) continue;
            if (amount <= 0) { perror("stdout"); close(fd); return 5; }
            written += (size_t)amount;
        }
    }
    close(fd);
    return 0;
}

static int print_identity(void) {
    io_registry_entry_t root = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/");
    if (!root) return 20;
    CFTypeRef target = IORegistryEntryCreateCFProperty(root, CFSTR("target-type"), kCFAllocatorDefault, 0);
    CFTypeRef ecid = NULL;
    io_registry_entry_t chosen = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen");
    if (chosen) {
        ecid = IORegistryEntryCreateCFProperty(chosen, CFSTR("unique-chip-id"), kCFAllocatorDefault, 0);
        IOObjectRelease(chosen);
    }
    if (!ecid) {
        ecid = IORegistryEntryCreateCFProperty(root, CFSTR("unique-chip-id"), kCFAllocatorDefault, 0);
    }
    IOObjectRelease(root);
    if (!ecid || CFGetTypeID(ecid) != CFDataGetTypeID() || CFDataGetLength(ecid) != 8 || !target) {
        if (ecid) CFRelease(ecid);
        if (target) CFRelease(target);
        return 21;
    }
    const UInt8 *bytes = CFDataGetBytePtr((CFDataRef)ecid);
    int valid = 0;
    if (CFGetTypeID(target) == CFDataGetTypeID()) {
        const UInt8 *name = CFDataGetBytePtr((CFDataRef)target);
        valid = CFDataGetLength((CFDataRef)target) >= 4 && memcmp(name, "N841", 4) == 0;
    } else if (CFGetTypeID(target) == CFStringGetTypeID()) {
        char name[32];
        valid = CFStringGetCString((CFStringRef)target, name, sizeof(name), kCFStringEncodingUTF8) &&
                strncmp(name, "N841", 4) == 0;
    }
    if (valid) {
        printf("ECID_RAW:");
        for (int i = 0; i < 8; i++) printf("%02X", bytes[i]);
        puts(" TARGET:N841");
    }
    CFRelease(ecid);
    CFRelease(target);
    return valid ? 0 : 22;
}

static int expected_hash_matches(const unsigned char *block, const char *hex) {
    if (strlen(hex) != 64) return 0;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(block, BLOCK_SIZE, digest);
    for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        char pair[3] = {hex[i * 2], hex[i * 2 + 1], 0};
        char *end = NULL;
        unsigned long value = strtoul(pair, &end, 16);
        if (!end || *end || value > 255 || (unsigned char)value != digest[i]) return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "read-range")) return print_range(argv[2], argv[3]);
    if (argc == 2 && !strcmp(argv[1], "version")) {
        puts("XR26_ROLEBLOCK_HASH_GUARD_V2");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "identity")) return print_identity();
    if ((argc != 3 && argc != 7) ||
        (strcmp(argv[1], "read") && strcmp(argv[1], "set"))) {
        fprintf(stderr, "usage: %s read block | read-range first count | set block verified-name old-role new-role before-sha256\n", argv[0]);
        return 2;
    }
    uint64_t block_number;
    if (parse_block(argv[2], &block_number)) return 2;
    int write_mode = !strcmp(argv[1], "set");
    if ((write_mode && argc != 7) || (!write_mode && argc != 3)) return 2;
    int fd = open(XR26_ROLEBLOCK_DEVICE, write_mode ? O_RDWR : O_RDONLY);
    if (fd < 0) { perror("open raw APFS container"); return 3; }

    unsigned char block[BLOCK_SIZE];
    if (read_exact(fd, block, block_number)) { perror("read APFS block"); close(fd); return 4; }
    if (!write_mode) {
        if (write(STDOUT_FILENO, block, BLOCK_SIZE) != BLOCK_SIZE) { perror("stdout"); close(fd); return 5; }
        close(fd);
        return 0;
    }

    if (memcmp(block + 32, "APSB", 4)) { fprintf(stderr, "block is not APSB\n"); close(fd); return 6; }
    uint64_t stored_checksum;
    memcpy(&stored_checksum, block, sizeof(stored_checksum));
    if (stored_checksum != fletcher64(block)) { fprintf(stderr, "APSB checksum mismatch\n"); close(fd); return 7; }
    if (!expected_hash_matches(block, argv[6])) {
        fprintf(stderr, "current block SHA-256 differs from host backup\n"); close(fd); return 12;
    }
    size_t actual_name_length = strnlen((const char *)block + NAME_OFFSET, 256);
    if (actual_name_length == 256 || strlen(argv[3]) != actual_name_length ||
        memcmp(block + NAME_OFFSET, argv[3], actual_name_length)) {
        fprintf(stderr, "unexpected volume name\n"); close(fd); return 8;
    }
    char *end = NULL;
    unsigned long old_role = strtoul(argv[4], &end, 0);
    if (!end || *end || old_role > UINT16_MAX) { close(fd); return 2; }
    unsigned long new_role = strtoul(argv[5], &end, 0);
    if (!end || *end || new_role > UINT16_MAX) { close(fd); return 2; }
    int xr26_target = !strcmp(argv[3], "XR26-Data") &&
                      ((old_role == 0x20 && new_role == 0x40) ||
                       (old_role == 0x40 && new_role == 0x20));
    int native_data_target = !strcmp(argv[3], "Data") &&
                             ((old_role == 0x40 && new_role == 0x00) ||
                              (old_role == 0x00 && new_role == 0x40));
    if (!xr26_target && !native_data_target) {
        fprintf(stderr, "target outside exact role allowlist\n"); close(fd); return 8;
    }
    uint16_t actual_role;
    memcpy(&actual_role, block + ROLE_OFFSET, sizeof(actual_role));
    if (actual_role != old_role) { fprintf(stderr, "unexpected current role: 0x%x\n", actual_role); close(fd); return 9; }
    uint16_t replacement = (uint16_t)new_role;
    memcpy(block + ROLE_OFFSET, &replacement, sizeof(replacement));
    uint64_t checksum = fletcher64(block);
    memcpy(block, &checksum, sizeof(checksum));
    off_t offset = (off_t)(block_number * BLOCK_SIZE);
    if (pwrite(fd, block, BLOCK_SIZE, offset) != BLOCK_SIZE || fsync(fd)) {
        perror("write APFS block"); close(fd); return 10;
    }
    int full_flush = fcntl(fd, F_FULLFSYNC);
    int full_flush_error = full_flush ? errno : 0;
    sync();
    sleep(5);
    close(fd);
    fd = open(XR26_ROLEBLOCK_DEVICE, O_RDONLY);
    if (fd < 0) { perror("reopen APFS container"); return 13; }
    unsigned char check[BLOCK_SIZE];
    if (read_exact(fd, check, block_number) || memcmp(check, block, BLOCK_SIZE)) {
        fprintf(stderr, "APSB readback mismatch\n"); close(fd); return 11;
    }
    close(fd);
    fprintf(stdout, "%s block=%" PRIu64 " role=0x%lx->0x%lx checksum=%" PRIx64
            " verified full_flush=%d errno=%d\n",
            argv[3], block_number, old_role, new_role, checksum, full_flush, full_flush_error);
    return 0;
}
