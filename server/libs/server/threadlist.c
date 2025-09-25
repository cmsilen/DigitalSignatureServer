#include "threadlist.h"

void threadlist_init(threadlist* list) {
    list->head = NULL;

    pthread_mutex_init(&list->lock, NULL);
}

void threadlist_delete(threadlist* list) {
    pthread_mutex_lock(&list->lock);
    threadlist_element* next = list->head;

    while(next) {
        threadlist_element* tmp = next;
        next = next->next;
        
        tmp->assigned_socket = 0;
        free(tmp);
    }
    list->head = NULL;

    pthread_mutex_unlock(&list->lock);
    pthread_mutex_destroy(&list->lock);
}

int threadlist_push(threadlist* list, pthread_t thread, int assigned_socket) {
    pthread_mutex_lock(&list->lock);

    threadlist_element* elem = (threadlist_element*) malloc(sizeof(threadlist_element));

    if(!elem) {
        pthread_mutex_unlock(&list->lock);
        return 0;
    }
        

    elem->thread = thread;
    elem->assigned_socket = assigned_socket;
    elem->next = list->head;
    list->head = elem;
    pthread_mutex_unlock(&list->lock);
    return 1;
}

int threadlist_remove_element(threadlist *list, pthread_t thread) {
    pthread_mutex_lock(&list->lock);
    threadlist_element* current = list->head;
    threadlist_element* before = list->head;

    if(pthread_equal(current->thread, thread)) {
        list->head = current->next;

        current->assigned_socket = 0;
        free(current);
        pthread_mutex_unlock(&list->lock);
        return 1;
    }
    if(!current->next) {
        pthread_mutex_unlock(&list->lock);
        return 0;
    }

    current = current->next;
    while(current) {
        if(pthread_equal(current->thread, thread)) {
            before->next = current->next;

            current->assigned_socket = 0;
            free(current);
            pthread_mutex_unlock(&list->lock);
            return 1;
        }
        current = current->next;
        before = before->next;
    }

    pthread_mutex_unlock(&list->lock);
    return 0;
}
