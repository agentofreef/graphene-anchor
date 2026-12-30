#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <termios.h>
#include <unistd.h>

static uint64_t pattern(uint64_t index) {
    uint64_t value = index + 0x5794b51a3fc982e7ULL;
    value = (value ^ (value >> 31)) * 0x946ca3564a31d25bULL;
    value = (value ^ (value >> 27)) * 0x53b19f753ba1af59ULL;
    return value ^ (value >> 33);
}

static void halt(void) {
    for (;;) pause();
}

int main(void) {
    int port = open("/dev/hvc0", O_RDWR);
    if (port >= 0 && (dup2(port, 0) < 0 || dup2(port, 1) < 0)) halt();
    struct termios mode;
    if (tcgetattr(0, &mode) < 0) halt();
    cfmakeraw(&mode);
    if (tcsetattr(0, TCSANOW, &mode) < 0) halt();
    setbuf(stdout, NULL);

    const size_t bytes = 7680ULL << 20;
    volatile uint64_t *memory = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                                     MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (memory == MAP_FAILED) {
        puts("\nGUEST FAILED");
        halt();
    }
    const size_t words = bytes / sizeof(*memory);
    for (size_t index = 0; index < words; ++index) memory[index] = pattern(index);
    printf("\nGUEST READY %zu\n", bytes);

    for (unsigned round = 1; round <= 3; ++round) {
        char command;
        if (read(0, &command, 1) != 1 || command != 'G') halt();
        for (size_t index = 0; index < words; ++index) {
            if (memory[index] != pattern(index)) {
                puts("GUEST FAILED");
                halt();
            }
        }
        printf("GUEST VERIFIED %u\n", round);
    }
    halt();
}
