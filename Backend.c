/*
 * Backend.c
 * ST5039CMD Task 1
 * Secure Authentication Backend
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>

#define SOCKET_PATH "/tmp/auth_socket"

struct Credentials
{
    char username[50];
    char password[50];
};

int main()
{
    int server_fd, client_fd;
    struct sockaddr_un addr;
    struct Credentials cred;
    char result[20];

    server_fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if(server_fd < 0)
    {
        perror("socket");
        exit(EXIT_FAILURE);
    }

    unlink(SOCKET_PATH);

    memset(&addr,0,sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, SOCKET_PATH);

    if(bind(server_fd,(struct sockaddr*)&addr,sizeof(addr)) < 0)
    {
        perror("bind");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    if(listen(server_fd,5) < 0)
    {
        perror("listen");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    printf("Backend started.\n");
    printf("Waiting for frontend...\n");

    client_fd = accept(server_fd,NULL,NULL);

    if(client_fd < 0)
    {
        perror("accept");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    if(read(client_fd,&cred,sizeof(cred)) <= 0)
    {
        perror("read");
        close(client_fd);
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    printf("\nReceived Request\n");
    printf("Username : %s\n",cred.username);

    /*
     * Example authentication
     * username = admin
     * password = password123
     */

    if(strcmp(cred.username,"admin")==0 &&
       strcmp(cred.password,"password123")==0)
    {
        strcpy(result,"SUCCESS");
    }
    else
    {
        strcpy(result,"FAILED");
    }

    printf("\nAuthentication Result : %s\n",result);

    printf("\nDropping privileges...\n");

    uid_t uid = getuid();

    if(setresuid(uid,uid,uid)==-1)
    {
        perror("setresuid");
    }
    else
    {
        printf("Privileges dropped successfully.\n");
    }

    printf("Real UID      : %d\n",getuid());
    printf("Effective UID : %d\n",geteuid());

    /*
     * Clear password from memory
     */

    memset(cred.password,0,sizeof(cred.password));

    write(client_fd,result,sizeof(result));

    close(client_fd);
    close(server_fd);

    unlink(SOCKET_PATH);

    printf("\nBackend finished.\n");

    return 0;
}