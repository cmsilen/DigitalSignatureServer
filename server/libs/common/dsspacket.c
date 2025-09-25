#include "dsspacket.h"


int dsspacket_encrypted_send(int socket, dsspacket* packet, unsigned char* key, uint64_t seq_num) {
    if(packet->length > MAX_PACKET_SIZE - sizeof(packet->length) - sizeof(packet->type)) {
        DEBUG("packet too big");
        return -1;
    }
    unsigned char* pt;
    uint16_t pt_size = sizeof(packet->type) + sizeof(packet->length) + packet->length;
    uint16_t offset = 0;
    DEBUG1("payload len: %d", packet->length);
    DEBUG1("pt len: %d", pt_size);

    // serializing application packet
    pt = malloc(pt_size);
    memcpy(pt + offset, &packet->type, sizeof(packet->type));
    offset += sizeof(packet->type);
    memcpy(pt + offset, &packet->length, sizeof(packet->length));
    offset += sizeof(packet->length);
    memcpy(pt + offset, packet->payload, packet->length);
    offset += packet->length;

    uint16_t ct_len;
    unsigned int tmp_ct_len;
    unsigned char* ct;
    unsigned char* tag;
    unsigned char* iv;
    derive_iv(key, seq_num, &iv);
    int res = aes_gcm_encrypt(pt, pt_size, (unsigned char*)&seq_num, sizeof(seq_num), key, iv, &ct, &tmp_ct_len, &tag);
    ct_len = tmp_ct_len;
    if(!res) {
        memset(pt, 0, pt_size);
        free(pt);
        return 0;
    }

    uint16_t send_size = ct_len;

    DEBUG1("final packet size: %d", send_size);
    send(socket, &send_size, sizeof(send_size), 0);
    send(socket, &seq_num, sizeof(seq_num), 0);
    send(socket, ct, ct_len, 0);
    res = send(socket, tag, TAG_SIZE, 0);

    memset(pt, 0, pt_size);
    free(pt);
    memset(ct, 0, ct_len);
    free(ct);
    memset(iv, 0, IV_SIZE);
    free(iv);
    memset(tag, 0, TAG_SIZE);
    free(tag);
    return res != 0;
}

int dsspacket_encrypted_recv(int socket, dsspacket* packet, unsigned char* key, uint64_t seq_num) {
    uint16_t enc_packet_size;
    uint64_t rcv_seq_num;
    int ret;

    ret = recv(socket, &enc_packet_size, sizeof(enc_packet_size), 0);           // get len
    if(!ret) {
        return 0;
    }
    DEBUG1("incoming ct len: %d", enc_packet_size);
    if(enc_packet_size > MAX_PACKET_SIZE) {
        return -1;
    }

    ret = recv(socket, &rcv_seq_num, sizeof(rcv_seq_num), 0);   // get seq num (aad)
    if(seq_num != rcv_seq_num) {
        return 0;
    }
    DEBUG1("incoming seq num: %llu", rcv_seq_num);

    unsigned int ct_len = enc_packet_size;
    unsigned char* ct = malloc(ct_len);
    unsigned char* tag = malloc(TAG_SIZE);
    recv(socket, ct, ct_len, 0);            // get ct
    ret = recv(socket, tag, TAG_SIZE, 0);   // get tag
    if(!ret) {
        free(ct);
        free(tag);
        return 0;
    }
    DEBUG("Received ct and tag");

    unsigned char* iv = NULL;
    unsigned char* pt = NULL;
    unsigned int pt_len;
    derive_iv(key, rcv_seq_num, &iv);
    DEBUG("iv derived");
    ret = aes_gcm_decrypt(ct, ct_len, (unsigned char*)&rcv_seq_num, sizeof(rcv_seq_num), tag, key, iv, &pt, &pt_len);
    if(!ret) {
        free(ct);
        free(tag);
        return 0;
    }
    DEBUG1("ct decrypted: %d", ret);
    DEBUG1("pt len: %d", pt_len);

    int offset = 0;
    memcpy(&packet->type, pt + offset, sizeof(packet->type));
    offset += sizeof(packet->type);
    memcpy(&packet->length, pt + offset, sizeof(packet->length));
    offset += sizeof(packet->length);
    
    packet->payload = malloc(packet->length);
    memcpy(packet->payload, pt + offset, packet->length);

    return 1;
}

void dsspacket_free(dsspacket* packet) {
    memset(packet->payload, 0, packet->length);
    free(packet->payload);
    packet->length = 0;
    packet->type = 0;
}