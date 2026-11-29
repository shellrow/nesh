/* Verify libc search expansion against a private loopback DNS authority. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    struct sockaddr_in bind_addr = {.sin_family = AF_INET, .sin_port = htons(53)};
    bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        perror("private loopback DNS listener");
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (pid == 0) {
        close(fd);
        alarm(5);
        if (chroot(argv[1]) || chdir("/"))
            _exit(1);
        struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *res;
        if (getaddrinfo("fixture", NULL, &hints, &res))
            _exit(1);
        struct sockaddr_in *answer = (struct sockaddr_in *)res->ai_addr;
        int ok = answer->sin_addr.s_addr == inet_addr("198.51.100.22");
        freeaddrinfo(res);
        _exit(ok ? 0 : 1);
    }
    struct sockaddr_in peer = {0};
    socklen_t peer_len = sizeof(peer);
    unsigned char msg[2048];
    const unsigned char question[] = "\007fixture\004nesh\004test\000\000\001\000\001";
    const size_t end = 12 + sizeof(question) - 1;
    struct timeval timeout = {.tv_sec = 5};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ssize_t n = recvfrom(fd, msg, sizeof(msg), 0, (struct sockaddr *)&peer, &peer_len);
    int valid =
        n >= (ssize_t)end &&
        !strncasecmp((const char *)msg + 12, (const char *)question, sizeof(question) - 6) &&
        !memcmp(msg + end - 5, question + sizeof(question) - 6, 5);
    if (valid) {
        /* Retain the transaction identifier and question case. Return a single A record. */
        const unsigned char header[] = {0x85, 0, 0, 1, 0, 1, 0, 0, 0, 0};
        const unsigned char answer[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 198, 51, 100, 22};
        memcpy(msg + 2, header, sizeof(header));
        memcpy(msg + end, answer, sizeof(answer));
        valid = sendto(fd, msg, end + sizeof(answer), 0, (struct sockaddr *)&peer, peer_len) ==
                (ssize_t)(end + sizeof(answer));
    }
    close(fd);
    int status;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) || !valid) {
        fputs("Private authoritative lookup failed\n", stderr);
        return 1;
    }
    return 0;
}
