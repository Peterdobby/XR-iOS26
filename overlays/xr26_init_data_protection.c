#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    int fd = open("/dev/console", O_WRONLY | O_NOCTTY);
    if (fd >= 0) {
        dprintf(fd, "XR26_DISK_BOOT: init_data_protection stub (SEP-less mode) -> exit 0\n");
        close(fd);
    }
    return 0;
}
