#include "utils.h"

void get_password(char *buffer, size_t size, const char *prompt) {
    struct termios oldt, newt;

    printf("%s", prompt);
    fflush(stdout); // Assicurarsi che il prompt venga stampato subito

    // Salva le impostazioni correnti del terminale
    if (tcgetattr(STDIN_FILENO, &oldt) != 0) {
        perror("tcgetattr");
        buffer[0] = '\0';
        return;
    }
    newt = oldt;

    // Disabilita l'echo
    newt.c_lflag &= ~ECHO;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &newt) != 0) {
        perror("tcsetattr");
        buffer[0] = '\0';
        return;
    }

    // Legge la password
    if (fgets(buffer, size, stdin) == NULL) {
        buffer[0] = '\0';
    } else {
        // Rimuove il newline finale, se presente
        buffer[strcspn(buffer, "\n")] = '\0';
    }

    // Ripristina le impostazioni originali del terminale
    if (tcsetattr(STDIN_FILENO, TCSANOW, &oldt) != 0) {
        perror("tcsetattr restore");
    }

    printf("\n"); // Vai a capo dopo la password
}

int wait_for_data(int sockfd, int timeout_sec) {
    fd_set readfds;
    struct timeval tv;
    int ret;

    FD_ZERO(&readfds);
    FD_SET(sockfd, &readfds);

    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;

    ret = select(sockfd + 1, &readfds, NULL, NULL, &tv);
    if (ret < 0) {
        perror("select");
        return -1; // socket error
    } else if (ret == 0) {
        return 0; // timeout
    } else {
        if (FD_ISSET(sockfd, &readfds)) {
            return 1; // ready
        }
    }
    return 0;
}