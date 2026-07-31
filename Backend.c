#define _GNU_SOURCE
/*
 * Backend.c  -  ST5039CMD Task 1
 * Secure Authentication Backend (privilege-separated)
 *
 *   2. Secure IPC        -> UNIX domain socket + SO_PEERCRED (kernel-verified peer)
 *   3. Privilege dropping -> setresuid() + runtime check that it cannot be undone
 *   4. Attack resistance  -> rejects unauthorised peers and malformed/partial input
 *   5. Shared memory      -> POSIX shm_open() buffer, mlock()ed, then zeroed
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define SOCKET_PATH "/tmp/auth_socket"
#define SHM_NAME    "/auth_pw_buffer"

struct Credentials {
    char username[50];
    char password[50];
};

/* read exactly n bytes or fail (defends against partial reads) */
static int read_exact(int fd, void *buf, size_t n) {
    size_t got = 0;
    char *p = buf;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

int main(void) {
    int server_fd, client_fd;
    struct sockaddr_un addr;
    char result[20];

    /* Remember the privilege we START with (e.g. root if run as setuid) */
    uid_t start_euid = geteuid();
    printf("Backend starting. Effective UID = %d (real UID = %d)\n",
           geteuid(), getuid());

    /* ---- Requirement 5: shared-memory password buffer ---- */
    int shm_fd = shm_open(SHM_NAME, O_CREAT | O_RDWR, 0600);
    if (shm_fd < 0) { perror("shm_open"); exit(EXIT_FAILURE); }
    if (ftruncate(shm_fd, sizeof(struct Credentials)) < 0) {
        perror("ftruncate"); exit(EXIT_FAILURE);
    }
    struct Credentials *cred = mmap(NULL, sizeof(struct Credentials),
                                    PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (cred == MAP_FAILED) { perror("mmap"); exit(EXIT_FAILURE); }
    /* lock the page in RAM so the password can never be swapped to disk */
    if (mlock(cred, sizeof(struct Credentials)) < 0)
        perror("mlock (continuing anyway)");

    /* ---- Requirement 2: set up UNIX domain socket ---- */
    server_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); exit(EXIT_FAILURE); }

    unlink(SOCKET_PATH);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); exit(EXIT_FAILURE);
    }
    if (listen(server_fd, 5) < 0) {
        perror("listen"); exit(EXIT_FAILURE);
    }

    printf("Backend started. Waiting for frontend...\n");
    client_fd = accept(server_fd, NULL, NULL);
    if (client_fd < 0) { perror("accept"); exit(EXIT_FAILURE); }

    /* ---- Requirement 4: attack resistance - verify WHO connected ---- */
    struct ucred peer;
    socklen_t len = sizeof(peer);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) < 0) {
        perror("SO_PEERCRED"); close(client_fd); exit(EXIT_FAILURE);
    }
    printf("Peer verified by kernel: PID=%d UID=%d GID=%d\n",
           peer.pid, peer.uid, peer.gid);
    /* Only accept the same user that started the service (or root). */
    if (peer.uid != getuid() && peer.uid != 0) {
        fprintf(stderr, "REJECTED: connection from untrusted UID %d\n", peer.uid);
        strcpy(result, "REJECTED");
        write(client_fd, result, sizeof(result));
        close(client_fd); exit(EXIT_FAILURE);
    }

    /* ---- Requirement 2: read credentials into shared memory ---- */
    if (read_exact(client_fd, cred, sizeof(struct Credentials)) < 0) {
        fprintf(stderr, "REJECTED: malformed/partial request\n");
        strcpy(result, "REJECTED");
        write(client_fd, result, sizeof(result));
        close(client_fd); exit(EXIT_FAILURE);
    }
    /* make sure strings are terminated (defend against non-terminated input) */
    cred->username[sizeof(cred->username) - 1] = '\0';
    cred->password[sizeof(cred->password) - 1] = '\0';

    printf("\nReceived request for username: %s\n", cred->username);

    /* ---- The actual (privileged) validation ---- */
    if (strcmp(cred->username, "soniya") == 0 &&
        strcmp(cred->password, "kali") == 0)
        strcpy(result, "SUCCESS");
    else
        strcpy(result, "FAILED");
    printf("Authentication result: %s\n", result);

    /* ---- Requirement 5: wipe the password buffer immediately ---- */
    memset(cred->password, 0, sizeof(cred->password));
    munlock(cred, sizeof(struct Credentials));
    munmap(cred, sizeof(struct Credentials));
    close(shm_fd);
    shm_unlink(SHM_NAME);

    /* ---- Requirement 3: permanently drop privileges ---- */
    printf("\nDropping privileges (was EUID %d)...\n", start_euid);
    uid_t real = getuid();
    if (setresuid(real, real, real) == -1) {
        perror("setresuid"); exit(EXIT_FAILURE);
    }
    printf("After drop -> Real UID: %d  Effective UID: %d\n",
           getuid(), geteuid());

    /* Runtime check: proves the drop is irreversible. */
    if (start_euid == 0) {
        if (seteuid(0) == 0) {
            printf("WARNING: privileges were NOT truly dropped!\n");
        } else {
            printf("Runtime check OK: cannot regain root (errno=%s)\n",
                   strerror(errno));
        }
    }

    /* Send the result back to the frontend */
    write(client_fd, result, sizeof(result));
    close(client_fd);
    close(server_fd);
    unlink(SOCKET_PATH);
    printf("\nBackend finished.\n");
    return 0;
}