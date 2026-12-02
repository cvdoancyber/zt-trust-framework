/*
 * bench.c - micro-benchmark đo chi phí (overhead) của cơ chế giám sát lên các system call
 * mà cảm biến eBPF / auditd theo dõi.
 *
 *   gcc -O2 -pthread -o bench bench.c
 *   ./bench <chế_độ> <số_lần>
 * Chế độ:
 *   open      open/close tệp KHÔNG được giám sát (/etc/hostname)  -> chi phí lọc trong nhân
 *   openw     open/close tệp được giám sát nhưng loại truy cập không khớp (/etc/passwd, đọc)
 *   exec      fork + execve("/bin/true")                           -> chi phí sự kiện exec/exit
 *   connect   connect/close TCP tới listener cục bộ                -> chi phí sự kiện mạng
 *   stat      stat("/etc/hostname")                                 -> đối chứng (không bị theo dõi)
 * Kết quả: một dòng CSV  chế_độ,số_lần,giây,ops_per_s,ns_per_op
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int listen_fd = -1;
static volatile int stop_srv = 0;

static void *server(void *arg)
{
    (void)arg;
    while (!stop_srv) {
        int c = accept(listen_fd, NULL, NULL);
        if (c >= 0)
            close(c);
    }
    return NULL;
}

static int run_open(const char *path, long n)
{
    for (long i = 0; i < n; i++) {
        int fd = open(path, O_RDONLY);
        if (fd < 0) {
            perror(path);
            return 1;
        }
        close(fd);
    }
    return 0;
}

static int run_exec(long n)
{
    for (long i = 0; i < n; i++) {
        pid_t p = fork();
        if (p == 0) {
            execl("/bin/true", "true", (char *)NULL);
            _exit(127);
        }
        if (p < 0) {
            perror("fork");
            return 1;
        }
        int st;
        waitpid(p, &st, 0);
    }
    return 0;
}

static int run_connect(long n)
{
    struct sockaddr_in a;
    socklen_t len = sizeof(a);
    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(listen_fd, (struct sockaddr *)&a, sizeof(a)) || listen(listen_fd, 1024)) {
        perror("bind/listen");
        return 1;
    }
    getsockname(listen_fd, (struct sockaddr *)&a, &len);
    pthread_t th;
    pthread_create(&th, NULL, server, NULL);
    for (long i = 0; i < n; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(s, (struct sockaddr *)&a, sizeof(a)) < 0) {
            perror("connect");
            close(s);
            return 1;
        }
        close(s);
    }
    stop_srv = 1;
    shutdown(listen_fd, SHUT_RDWR);
    close(listen_fd);
    return 0;
}

static int run_stat(long n)
{
    struct stat st;
    for (long i = 0; i < n; i++)
        if (stat("/etc/hostname", &st) < 0) {
            perror("stat");
            return 1;
        }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "dùng: %s <open|openw|exec|connect|stat> <số_lần>\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    long n = atol(argv[2]);
    double t0 = now_s();
    int rc;
    if (!strcmp(mode, "open"))
        rc = run_open("/etc/hostname", n);
    else if (!strcmp(mode, "openw"))
        rc = run_open("/etc/passwd", n);
    else if (!strcmp(mode, "exec"))
        rc = run_exec(n);
    else if (!strcmp(mode, "connect"))
        rc = run_connect(n);
    else if (!strcmp(mode, "stat"))
        rc = run_stat(n);
    else {
        fprintf(stderr, "chế độ không hợp lệ: %s\n", mode);
        return 2;
    }
    double dt = now_s() - t0;
    if (rc == 0)
        printf("%s,%ld,%.6f,%.1f,%.1f\n", mode, n, dt, n / dt, dt * 1e9 / n);
    return rc;
}
