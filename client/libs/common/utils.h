#ifndef UTILS_H
#define UTILS_H

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <termios.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>

void get_password(char *buffer, size_t size, const char *prompt);
int wait_for_data(int socket, int timeout);

#endif