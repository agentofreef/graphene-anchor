#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

// PID 1 on the read-only ISO. hvc0 carries only commands and test results.
static uint8_t payload[1024 * 1024 + 37];

static _Noreturn void halt(void) {
    for (;;) pause();
}

static _Noreturn void fail(const char *operation) {
    printf("VMX FAIL %s\n", operation);
    halt();
}

static _Noreturn void fail_errno(const char *operation) {
    printf("VMX FAIL %s errno=%d\n", operation, errno);
    halt();
}

static void command(char expected) {
    char c;
    if (read(STDIN_FILENO, &c, 1) != 1 || c != expected) fail("serial command");
}

static uint8_t pattern(unsigned round, size_t offset) {
    return (uint8_t)(round * 71 + offset * 37 + (offset >> 8) + (offset >> 16));
}

static int connect_port(int expect_refusal, unsigned port) {
    struct sockaddr_vm host = {
        .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = port
    };
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) fail_errno("socket AF_VSOCK");
    int result = connect(fd, (struct sockaddr *)&host, sizeof(host));
    if (expect_refusal) {
        if (result == 0) fail("connected without listener");
        if (errno != ECONNRESET && errno != ECONNREFUSED) fail_errno("expected listener refusal");
        close(fd);
        return -1;
    }
    if (result < 0) fail_errno("connect host");
    return fd;
}

static void exchange(unsigned round) {
    command('M');
    for (int i = 0; i < 2; i++) {
        unsigned char sample[40] = { 'G', 'A', 'M', '1', 1, 244, 1, 0 };
        sample[12] = 16;
        sample[20] = 32;
        sample[30] = i * 16;
        sample[38] = i * 8;
        int metrics = connect_port(0, 53933);
        unsigned char ack = 0;
        if (send(metrics, sample, sizeof(sample), MSG_NOSIGNAL) != sizeof(sample) ||
            shutdown(metrics, SHUT_WR) || recv(metrics, &ack, 1, 0) != 1 || ack != 1 ||
            recv(metrics, &ack, 1, 0) != 0) fail("metrics receipt");
        close(metrics);
        if (!i) usleep(1000000);
    }
    puts("VMX METRICS");
    command('P');
    connect_port(1, 53933);
    int setup = connect_port(0, 53932);
    const unsigned char expected[] = { 'G', 'A', 'S', '1', 2, 0, 4, 3 };
    unsigned char choices[sizeof(expected)];
    if (recv(setup, choices, sizeof(choices), MSG_WAITALL) != sizeof(choices) ||
        memcmp(expected, choices, sizeof(choices))) fail("setup choices");
    close(setup);
    puts("VMX SETUP");
    command('T');
    connect_port(1, 53932);
    int fd = connect_port(0, 53931);
    puts("VMX CONNECTED");
    for (size_t i = 0; i < sizeof(payload);) {
        ssize_t n = recv(fd, payload + i, sizeof(payload) - i, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) fail_errno("receive");
        if (n == 0) fail("premature EOF");
        i += (size_t)n;
    }
    for (size_t i = 0; i < sizeof(payload); ++i) {
        if (payload[i] != pattern(round, i)) fail("host payload");
        payload[i] ^= 0xff;
    }
    for (size_t i = 0; i < sizeof(payload);) {
        ssize_t n = send(fd, payload + i, sizeof(payload) - i, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) fail_errno("send");
        if (n == 0) fail("empty send");
        i += (size_t)n;
    }
    printf("VMX SENT %u\n", round);

    // The host signals over hvc0 only after removing the listener AND closing
    // the accepted connection. Neither a timeout nor a silent peer is success.
    command('X');
    char byte;
    ssize_t n = recv(fd, &byte, 1, 0);
    if (n > 0) fail("received data after close");
    if (n < 0 && errno != ECONNRESET) fail_errno("expected EOF/reset");
    if (send(fd, "!", 1, MSG_NOSIGNAL) != -1) fail("send succeeded after close");
    if (errno != EPIPE && errno != ENOTCONN && errno != ECONNRESET) fail_errno("send after close");
    close(fd);
    connect_port(1, 53931);
    printf("VMX CLOSED %u\n", round);
}

static void expect_denied(const char *path, int flags) {
    if (open(path, O_WRONLY | flags, 0600) >= 0) fail("writable share");
    if (errno != EROFS && errno != EACCES && errno != EPERM) fail_errno("expected read-only share");
}

static void await_byte(const char *path, uint8_t expected) {
    for (int i = 0; i < 80; ++i) {
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            uint8_t byte = 0;
            ssize_t count = read(fd, &byte, 1);
            close(fd);
            if (count == 1 && byte == expected) return;
        }
        usleep(50000);
    }
    fail("missing live update");
}

static void check_share(unsigned round) {
    command('F');
    // Deliberately omit MS_RDONLY so the guest mount flag cannot by itself
    // satisfy the negative tests. Keep this mount across save/restore.
    if (round == 1 && mount("VMExchange", "/share", "virtiofs",
                            MS_NODEV | MS_NOSUID | MS_NOEXEC, NULL) < 0)
        fail_errno("mount virtiofs");
    const char *path = round == 1 ? "/share/工作区文件传输.app/one.bin" : "/share/工作区文件传输.app/two.bin";
    int fd = open(path, O_RDONLY);
    if (fd < 0) fail_errno("open share");
    uint8_t buf[8192];
    size_t offset = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) fail_errno("read share");
        if (n == 0) break;
        for (ssize_t i = 0; i < n; ++i)
            if (buf[i] != pattern(round, offset++)) fail("shared bytes");
    }
    if (offset != sizeof(payload)) fail("shared length");
    close(fd);
    expect_denied(path, 0);
    expect_denied("/share/工作区文件传输.app/create.bin", O_CREAT | O_EXCL);
    expect_denied("/share/工作区设置.app/create.bin", O_CREAT | O_EXCL);
    if (round == 2) {
        await_byte("/share/工作区监测.app/two.bin", pattern(round, 0));
        expect_denied("/share/工作区监测.app/create.bin", O_CREAT | O_EXCL);
    }
    if (open("/share/live", O_DIRECTORY | O_RDONLY) >= 0) fail("stale live directory");
    printf("VMX READONLY %u\n", round);

    command('A');
    await_byte("/share/live/value", 'A');
    await_byte("/share/live/removed", 'E');
    if (open("/share/live/link", O_RDONLY) >= 0) fail("link exposed");
    expect_denied("/share/live/value", 0);
    expect_denied("/share/live/create", O_CREAT | O_EXCL);
    puts("VMX SHARED");
    command('B');
    await_byte("/share/live/added", 'C');
    await_byte("/share/live/value", 'B');
    for (int i = 0; i < 80; ++i) {
        int removed = open("/share/live/removed", O_RDONLY);
        if (removed < 0 && errno == ENOENT) break;
        if (removed < 0 || i == 79) fail("removed entry remained visible");
        close(removed);
        usleep(50000);
    }
    int held = open("/share/live", O_DIRECTORY | O_RDONLY);
    if (held < 0) fail_errno("open live directory");
    puts("VMX UPDATED");
    command('D');
    if (open("/share/live/later", O_RDONLY) >= 0) fail("delivered after unshare");
    if (errno != ENOENT && errno != EACCES && errno != ESTALE && errno != EIO)
        fail_errno("unexpected unshare error");
    if (openat(held, "later", O_RDONLY) >= 0) fail("delivered via previous directory handle");
    if (openat(held, "after-stop", O_RDONLY) >= 0) fail("old directory exposed unread content");
    close(held);
    puts("VMX DETACHED");
}

// This single process survives both view switches and the real VZ restore.
static void count_while_browsing(unsigned round) {
    static unsigned count;
    command('N');
    for (unsigned i = 0; i < 8; ++i) {
        usleep(50000);
        ++count;
    }
    if (count != 8 * round) fail("guest counter restarted");
    printf("VMX COUNT %u\n", count);
}

int main(void) {
    int port = open("/dev/hvc0", O_RDWR);
    if (port < 0 || dup2(port, 0) < 0 || dup2(port, 1) < 0) halt();
    struct termios mode;
    if (tcgetattr(0, &mode) < 0) halt();
    cfmakeraw(&mode);
    if (tcsetattr(0, TCSANOW, &mode) < 0) halt();
    setbuf(stdout, NULL);
    puts("\nVMX READY");
    count_while_browsing(1);
    exchange(1);
    check_share(1);

    command('R');
    for (size_t i = 0; i < sizeof(payload); ++i)
        if (payload[i] != (uint8_t)~pattern(1, i)) fail("restored memory");
    connect_port(1, 53931);
    puts("VMX RESTORED CLOSED");
    count_while_browsing(2);
    exchange(2);
    check_share(2);
    halt();
}
