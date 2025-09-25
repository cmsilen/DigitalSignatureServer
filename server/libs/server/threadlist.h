#ifndef THREADLIST_H
#define THREADLIST_H

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    pthread_t thread;
    int assigned_socket;
    void* next;
} threadlist_element;

typedef struct {
    threadlist_element* head;
    pthread_mutex_t lock;
} threadlist;

void threadlist_init(threadlist* list);
void threadlist_delete(threadlist* list);
int threadlist_push(threadlist* list, pthread_t thread, int assigned_socket);
int threadlist_remove_element(threadlist* list, pthread_t thread);

#endif
