#define _GNU_SOURCE
/*
 * Frontend.c  -  ST5039CMD Task 1
 * Secure Authentication Frontend (unprivileged input collector)
 *
 * The frontend NEVER validates the password. It only collects input
 * and hands it to the trusted backend over a UNIX domain socket.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>

#define SOCKET_PATH "/tmp/auth_socket"

struct Credentials {
    char username[50];
    char password[50];
};

/* write exactly n bytes or fail */
static int write_exact(int fd, const void *buf, size_t n) {
    size_t sent = 0;
    const char *p = buf;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

int main(void) {
    int sockfd;
    struct sockaddr_un addr;
    struct Credentials cred;
    char result[20];

    memset(&cred, 0, sizeof(cred));

    sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sockfd < 0) { perror("socket"); exit(EXIT_FAILURE); }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect"); close(sockfd); exit(EXIT_FAILURE);
    }

    printf("Enter Username: ");
    if (scanf("%49s", cred.username) != 1) { close(sockfd); exit(EXIT_FAILURE); }
    printf("Enter Password: ");
    if (scanf("%49s", cred.password) != 1) { close(sockfd); exit(EXIT_FAILURE); }

    if (write_exact(sockfd, &cred, sizeof(cred)) < 0) {
        perror("write"); close(sockfd); exit(EXIT_FAILURE);
    }

    memset(cred.password, 0, sizeof(cred.password)); /* wipe our copy */

    if (read(sockfd, result, sizeof(result)) <= 0) {
        perror("read"); close(sockfd); exit(EXIT_FAILURE);
    }
    result[sizeof(result) - 1] = '\0';
    printf("\nAuthentication Result: %s\n", result);

    close(sockfd);
    return 0;
}