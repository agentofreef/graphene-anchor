#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

// SnapshotLoad reads one 'G' per verification. Check a different uncached
// sector each time, before letting it verify all 7.5 GiB of anonymous memory.
static ssize_t read_command(int fd, void *buffer, size_t size) {
    ssize_t count = read(fd, buffer, size);
    if (count != 1 || *(char *)buffer != 'G') return count;

    static unsigned round;
    ++round;
    static unsigned char block[4096] __attribute__((aligned(4096)));
    int disk = open("/dev/vdb", O_RDONLY | O_DIRECT);
    if (disk < 0) {
        puts("GUEST FAILED open vdb");
        return -1;
    }
    ssize_t n = pread(disk, block, sizeof(block), (off_t)round << 26);
    close(disk);
    if (n != sizeof(block)) {
        puts("GUEST FAILED read vdb");
        return -1;
    }
    for (size_t i = 0; i < sizeof(block); ++i) {
        if (block[i] != 0x40 + round) {
            puts("GUEST FAILED data vdb");
            return -1;
        }
    }
    return count;
}

#define read read_command
#include "../SnapshotLoad/guest.c"
