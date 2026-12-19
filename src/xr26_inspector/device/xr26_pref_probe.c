/* Read-only diagnostic for the effective migration preference scope on iOS. */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define PREF_PATH "/var/mobile/Library/Preferences/com.apple.migration.plist"
#define CACHE_PATH "/var/mobile/Library/Caches"

/* Inspect each component of the path used by mobile preferences and caches.
 * The system mounts the separate XR26-Data volume at /private/var; a directory
 * with the wrong search permission can make every deeper stat return EACCES. */
static const struct {
    const char *label;
    const char *path;
} ANCESTORS[] = {
    {"private", "/private"},
    {"data_root", "/private/var"},
    {"mobile_dir", "/private/var/mobile"},
    {"mobile_library", "/private/var/mobile/Library"},
    {"var_alias", "/var"},
    {"mobile_preferences", "/var/mobile/Library/Preferences"},
};

static void print_quoted(const char *value) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (*p == '\\' || *p == '"') putchar('\\');
        if (*p >= 32 && *p < 127) putchar(*p);
        else printf("\\x%02x", *p);
    }
    putchar('"');
}

static void print_cf_string(CFStringRef string) {
    char value[512];
    if (!CFStringGetCString(string, value, sizeof(value), kCFStringEncodingUTF8)) {
        fputs("<unprintable>", stdout);
        return;
    }
    print_quoted(value);
}

static void print_preference(const char *phase, const char *host_name,
                             CFStringRef host) {
    const Boolean synced = CFPreferencesSynchronize(
        CFSTR("com.apple.migration"), kCFPreferencesCurrentUser, host);
    CFPropertyListRef value = CFPreferencesCopyValue(
        CFSTR("LastSystemVersion"), CFSTR("com.apple.migration"),
        kCFPreferencesCurrentUser, host);
    printf("preference phase=%s host=%s synchronize=%s ", phase,
           host_name, synced ? "true" : "false");
    if (!value) {
        puts("type=absent value=<null>");
        return;
    }
    CFTypeID kind = CFGetTypeID(value);
    if (kind == CFStringGetTypeID()) {
        fputs("type=string value=", stdout);
        print_cf_string((CFStringRef)value);
        putchar('\n');
    } else if (kind == CFBooleanGetTypeID()) {
        printf("type=boolean value=%s\n",
               CFBooleanGetValue((CFBooleanRef)value) ? "true" : "false");
    } else if (kind == CFNumberGetTypeID()) {
        long long number = 0;
        if (CFNumberGetValue((CFNumberRef)value, kCFNumberLongLongType,
                             &number))
            printf("type=number value=%lld\n", number);
        else puts("type=number value=<unprintable>");
    } else {
        CFStringRef description = CFCopyTypeIDDescription(kind);
        fputs("type=", stdout);
        if (description) {
            print_cf_string(description);
            CFRelease(description);
        } else {
            fputs("<unknown>", stdout);
        }
        puts(" value=<omitted>");
    }
    CFRelease(value);
}

static void print_cache_access(const char *phase) {
    if (chdir(CACHE_PATH) == 0) {
        printf("cache phase=%s chdir=ok\n", phase);
        if (chdir("/") != 0)
            printf("cache phase=%s restore_cwd_errno=%d\n", phase, errno);
    } else {
        printf("cache phase=%s chdir=failed errno=%d message=%s\n",
               phase, errno, strerror(errno));
    }
}

static void print_stat(const char *phase, const char *label, const char *path) {
    struct stat info;
    if (stat(path, &info) == 0) {
        printf("path phase=%s name=%s stat=ok uid=%lu gid=%lu mode=%04o kind=%s\n",
               phase, label, (unsigned long)info.st_uid,
               (unsigned long)info.st_gid, (unsigned)(info.st_mode & 07777),
               S_ISREG(info.st_mode) ? "file" : S_ISDIR(info.st_mode) ? "dir" : "other");
    } else {
        printf("path phase=%s name=%s stat=failed errno=%d\n",
               phase, label, errno);
    }
}

static void print_dir_access(const char *phase, const char *label,
                             const char *path) {
    if (chdir(path) == 0) {
        printf("path phase=%s name=%s chdir=ok\n", phase, label);
        if (chdir("/") != 0)
            printf("path phase=%s name=%s restore_cwd_errno=%d\n",
                   phase, label, errno);
    } else {
        printf("path phase=%s name=%s chdir=failed errno=%d\n",
               phase, label, errno);
    }
}

static void print_xattr_names(const char *phase, const char *label,
                              const char *path) {
    char names[4096];
    ssize_t length = listxattr(path, names, sizeof(names), XATTR_NOFOLLOW);
    if (length < 0) {
        printf("path phase=%s name=%s listxattr=failed errno=%d\n",
               phase, label, errno);
        return;
    }
    printf("path phase=%s name=%s listxattr=ok names=", phase, label);
    if (length == 0) {
        puts("<none>");
        return;
    }
    size_t pos = 0;
    int first = 1;
    while (pos < (size_t)length) {
        size_t remaining = (size_t)length - pos;
        size_t name_length = strnlen(names + pos, remaining);
        if (name_length == remaining) {
            puts("<malformed>");
            return;
        }
        if (!first) putchar(',');
        print_quoted(names + pos);
        first = 0;
        pos += name_length + 1;
    }
    putchar('\n');
}

static void print_fixed_access(const char *phase) {
    for (size_t index = 0; index < sizeof(ANCESTORS) / sizeof(ANCESTORS[0]);
         index++) {
        print_stat(phase, ANCESTORS[index].label, ANCESTORS[index].path);
        print_dir_access(phase, ANCESTORS[index].label, ANCESTORS[index].path);
    }
    print_stat(phase, "migration_plist", PREF_PATH);
    int descriptor = open(PREF_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (descriptor >= 0) {
        printf("path phase=%s name=migration_plist open=ok\n", phase);
        close(descriptor);
    } else {
        printf("path phase=%s name=migration_plist open=failed errno=%d\n",
               phase, errno);
    }
    print_xattr_names(phase, "migration_plist", PREF_PATH);
    print_stat(phase, "caches", CACHE_PATH);
    print_xattr_names(phase, "caches", CACHE_PATH);
    print_cache_access(phase);
}

static void print_mobile_home(const char *phase) {
    errno = 0;
    struct passwd *mobile = getpwuid(501);
    if (!mobile) {
        printf("passwd phase=%s lookup=failed errno=%d\n", phase, errno);
        return;
    }
    printf("passwd phase=%s lookup=ok uid=%lu gid=%lu home=", phase,
           (unsigned long)mobile->pw_uid, (unsigned long)mobile->pw_gid);
    print_quoted(mobile->pw_dir ? mobile->pw_dir : "");
    putchar('\n');
}

static void print_platform_uuid(void) {
    io_service_t service = IOServiceGetMatchingService(
        MACH_PORT_NULL, IOServiceMatching("IOPlatformExpertDevice"));
    if (!service) {
        puts("platform_uuid=<service unavailable>");
        return;
    }
    CFTypeRef uuid = IORegistryEntryCreateCFProperty(
        service, CFSTR("IOPlatformUUID"), kCFAllocatorDefault, 0);
    IOObjectRelease(service);
    if (uuid && CFGetTypeID(uuid) == CFStringGetTypeID()) {
        fputs("platform_uuid=", stdout);
        print_cf_string((CFStringRef)uuid);
        putchar('\n');
    } else {
        puts("platform_uuid=<not published>");
    }
    if (uuid) CFRelease(uuid);
}

static void inspect(const char *phase) {
    printf("identity phase=%s uid=%ld euid=%ld gid=%ld egid=%ld\n",
           phase, (long)getuid(), (long)geteuid(), (long)getgid(),
           (long)getegid());
    print_preference(phase, "current", kCFPreferencesCurrentHost);
    print_preference(phase, "any", kCFPreferencesAnyHost);
    print_mobile_home(phase);
    print_fixed_access(phase);
    fflush(stdout);
}

int main(void) {
    if (geteuid() != 0) {
        print_platform_uuid();
        inspect("initial");
        puts("mobile_phase=skipped reason=requires_root");
        return 0;
    }
    int ready[2];
    if (pipe(ready) != 0) {
        printf("mobile_phase=failed pipe_errno=%d\n", errno);
        return 1;
    }
    pid_t child = fork();
    if (child < 0) {
        close(ready[0]);
        close(ready[1]);
        printf("mobile_phase=failed fork_errno=%d\n", errno);
        return 1;
    }
    if (child == 0) {
        close(ready[1]);
        char signal_byte;
        if (read(ready[0], &signal_byte, 1) != 1) return 1;
        close(ready[0]);
        gid_t mobile_gid = 501;
        if (setgroups(1, &mobile_gid) != 0 ||
            setgid(mobile_gid) != 0 || setuid(501) != 0) {
            printf("mobile_phase=failed set_identity_errno=%d\n", errno);
            return 1;
        }
        if (setenv("HOME", "/var/mobile", 1) != 0) {
            printf("mobile_phase=failed set_home_errno=%d\n", errno);
            return 1;
        }
        inspect("mobile501");
        return 0;
    }
    close(ready[0]);
    print_platform_uuid();
    inspect("initial");
    if (write(ready[1], "x", 1) != 1) {
        close(ready[1]);
        return 1;
    }
    close(ready[1]);
    int status = 0;
    if (waitpid(child, &status, 0) < 0) {
        printf("mobile_phase=failed wait_errno=%d\n", errno);
        return 1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
