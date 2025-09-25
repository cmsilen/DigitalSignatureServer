#ifndef DSSPACKET_H
#define DSSPACKET_H

#include <stdlib.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <sys/socket.h>

#include "openssl_utils.h"

//#define DSSPACKET_DEBUG

#ifdef DSSPACKET_DEBUG
#define DEBUG(x) printf("[DEBUG] "); printf(x); printf("\n")
#define DEBUG1(x, y) printf("[DEBUG] "); printf(x, y); printf("\n")
#else
#define DEBUG(x) ;
#define DEBUG1(x, y) ;
#endif


#define MAX_PACKET_SIZE     1024

#define CREATEKEYS_TYPE     0x00
#define SIGNDOC_TYPE        0x01
#define GETPUBLICKEY_TYPE   0x02
#define DELETEKEYS_TYPE     0x03

#define CLIENTAUTH_TYPE     0x04
#define AUTHRESP_TYPE       0x05
#define NEWPASS_TYPE        0x06
#define NEWPASSRESP_TYPE    0x07

// application level packet
typedef struct {
    uint8_t type;
    uint16_t length;
    uint8_t* payload;
} dsspacket;

// socket level packet
typedef struct {
    uint16_t length;    // plain, not authenticated
    uint64_t seq_num;   // plain, authenticated
    unsigned char* ct;
    unsigned char* tag;
} encpacket;


int dsspacket_encrypted_send(int socket, dsspacket* packet, unsigned char* key, uint64_t seq_num);
int dsspacket_encrypted_recv(int socket, dsspacket* packet, unsigned char* key, uint64_t seq_num);

void dsspacket_free(dsspacket* packet);

#endif