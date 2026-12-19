/* One-time XR26 user-session bootstrap mount path. The normal boot wrapper
 * remains mount_single.c; this variant only replaces its phase-2 delegation.
 * It must be installed temporarily with a verified stock backup. */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static int g_cfd = -1;

static void clog(const char *fmt, ...) {
    if (g_cfd < 0) g_cfd = open("/dev/console", O_WRONLY | O_NOCTTY);
    if (g_cfd < 0) return;
    va_list ap;
    va_start(ap, fmt);
    vdprintf(g_cfd, fmt, ap);
    va_end(ap);
}

static int run_cmd(char *const argv[]) {
    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
    if (rc != 0) return -rc;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -errno;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static int run_cmd_capture(char *const argv[], char *buf, size_t bufsz) {
    int fds[2];
    if (pipe(fds) != 0) return -1;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&fa, fds[0]);
    posix_spawn_file_actions_addclose(&fa, fds[1]);
    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(fds[1]);
    if (rc != 0) {
        close(fds[0]);
        return -1;
    }
    size_t total = 0;
    while (total + 1 < bufsz) {
        ssize_t n = read(fds[0], buf + total, bufsz - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';
    close(fds[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    while (total > 0 && (buf[total - 1] == '\n' || buf[total - 1] == '\r' || buf[total - 1] == ' ')) {
        buf[--total] = '\0';
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void ensure_dir(const char *path, mode_t mode) {
    mkdir(path, mode);
    chmod(path, mode);
    chown(path, 0, 0);
}

static void link_preboot_manifest_to_active(void) {
    FILE *f = fopen("/private/preboot/active", "r");
    if (!f) {
        clog("XR26_SINGLE_MOUNT: /private/preboot/active missing\n");
        return;
    }
    char active[160];
    memset(active, 0, sizeof(active));
    if (!fgets(active, sizeof(active), f)) {
        fclose(f);
        return;
    }
    fclose(f);
    size_t alen = strlen(active);
    while (alen > 0 && (active[alen - 1] == '\n' || active[alen - 1] == '\r')) active[--alen] = '\0';
    if (alen < 16) return;

    io_registry_entry_t chosen = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen");
    if (!chosen) return;
    CFTypeRef prop = IORegistryEntryCreateCFProperty(chosen, CFSTR("boot-manifest-hash"), kCFAllocatorDefault, 0);
    IOObjectRelease(chosen);
    if (!prop || CFGetTypeID(prop) != CFDataGetTypeID()) {
        if (prop) CFRelease(prop);
        return;
    }
    CFIndex len = CFDataGetLength((CFDataRef)prop);
    const UInt8 *bytes = CFDataGetBytePtr((CFDataRef)prop);
    if (len > 0 && len <= 64) {
        char hex[130];
        static const char hd[] = "0123456789ABCDEF";
        for (CFIndex i = 0; i < len; i++) {
            hex[2 * i] = hd[bytes[i] >> 4];
            hex[2 * i + 1] = hd[bytes[i] & 0xF];
        }
        hex[2 * len] = '\0';
        if (strcmp(hex, active) != 0) {
            char dst[256];
            snprintf(dst, sizeof(dst), "/private/preboot/%s", hex);
            struct stat st;
            if (lstat(dst, &st) == 0 && S_ISLNK(st.st_mode)) {
                unlink(dst);
            }
            if (lstat(dst, &st) != 0) {
                int rc = symlink(active, dst);
                clog("XR26_SINGLE_MOUNT: symlink %s -> %s (rc=%d)\n", dst, active, rc);
            }
        }
    }
    CFRelease(prop);
}

static void mount_cryptexes(void) {
    ensure_dir("/private/preboot/Cryptexes", 0755);
    ensure_dir("/private/preboot/Cryptexes/OS", 0755);
    ensure_dir("/private/preboot/Cryptexes/App", 0755);

    int mounted_os = 0, mounted_app = 0;
    for (int s = 7; s <= 16; s++) {
        char dev[32];
        snprintf(dev, sizeof(dev), "/dev/disk1s%d", s);
        if (access(dev, F_OK) != 0) continue;
        char name[128];
        char *probe_argv[] = {"/System/Library/Filesystems/apfs.fs/apfs.util", "-p", dev, NULL};
        if (run_cmd_capture(probe_argv, name, sizeof(name)) != 0) continue;
        if (!mounted_os && strcmp(name, "XR26-SysOS") == 0) {
            char *m_argv[] = {"/sbin/mount_apfs", "-o", "ro", dev, "/private/preboot/Cryptexes/OS", NULL};
            int rc = run_cmd(m_argv);
            clog("XR26_SINGLE_MOUNT: %s (XR26-SysOS) -> Cryptexes/OS rc=%d\n", dev, rc);
            if (rc == 0) mounted_os = 1;
        } else if (!mounted_app && strcmp(name, "XR26-AppOS") == 0) {
            char *m_argv[] = {"/sbin/mount_apfs", "-o", "ro", dev, "/private/preboot/Cryptexes/App", NULL};
            int rc = run_cmd(m_argv);
            clog("XR26_SINGLE_MOUNT: %s (XR26-AppOS) -> Cryptexes/App rc=%d\n", dev, rc);
            if (rc == 0) mounted_app = 1;
        }
    }
}

static void install_ssh_keys(void) {
    if (access("/etc/xr26_authorized_keys", R_OK) != 0) return;
    ensure_dir("/private/var/root", 0750);
    ensure_dir("/private/var/root/.ssh", 0700);
    FILE *in = fopen("/etc/xr26_authorized_keys", "rb");
    if (!in) return;
    FILE *out = fopen("/private/var/root/.ssh/authorized_keys", "wb");
    if (out) {
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, out);
        fclose(out);
        chmod("/private/var/root/.ssh/authorized_keys", 0600);
        chown("/private/var/root/.ssh/authorized_keys", 0, 0);
    }
    fclose(in);
}

static void spawn_dropbear(void) {
    if (access("/usr/local/bin/dropbear", X_OK) != 0) {
        clog("XR26_DISK_SSH_SPAWN: /usr/local/bin/dropbear missing\n");
        return;
    }
    char *db_argv[] = {
        "/usr/local/bin/dropbear",
        "-E", "-m", "-s", "-g",
        "-p", "22",
        "-r", "/private/etc/dropbear/dropbear_rsa_host_key",
        NULL
    };
    pid_t pid = 0;
    int rc = posix_spawn(&pid, db_argv[0], NULL, NULL, db_argv, environ);
    clog("XR26_DISK_SSH_SPAWN rc=%d pid=%d\n", rc, (int)pid);
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "-P") == 0 && strcmp(argv[2], "1") == 0) {
        char *orig_argv[] = {"/sbin/mount.orig", "-P", "1", NULL};
        int rc = run_cmd(orig_argv);
        clog("XR26_SINGLE_MOUNT: mount.orig -P 1 rc=%d\n", rc);
        link_preboot_manifest_to_active();
        mount_cryptexes();
        return rc;
    }
    if (argc >= 3 && strcmp(argv[1], "-P") == 0 && strcmp(argv[2], "2") == 0) {
        /* V17 first-boot route: avoid mount.orig's Enhanced-APFS phase-2
         * key migration. The target was already seeded by data_prepare. */
        char *data_argv[] = {"/sbin/mount_apfs", "-o", "nosuid,nodev",
                             "/dev/disk1s12", "/private/var", NULL};
        int rc = run_cmd(data_argv);
        clog("XR26_BOOTSTRAP_MOUNT: phase2 data(disk1s12) rc=%d\n", rc);
        if (rc != 0) return rc;
        ensure_dir("/private/var/hardware", 0755);
        char *hardware_argv[] = {"/sbin/mount_apfs", "-o", "rdonly,nosuid,nodev,nobrowse",
                                 "/dev/disk1s5", "/private/var/hardware", NULL};
        int hardware_rc = run_cmd(hardware_argv);
        clog("XR26_BOOTSTRAP_MOUNT: phase2 hardware(disk1s5) rc=%d\n", hardware_rc);
        install_ssh_keys();
        spawn_dropbear();
        return 0;
    }
    argv[0] = "/sbin/mount.orig";
    execv("/sbin/mount.orig", argv);
    return 127;
}
