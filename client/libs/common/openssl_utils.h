#ifndef OPENSSL_UTILS_H
#define OPENSSL_UTILS_H

#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

#include "log.h"

#define SESSION_KEY_SIZE 16
#define IV_SIZE 12
#define TAG_SIZE 16

unsigned int hash_data(unsigned char* data, int size, unsigned char** digest);
void derive_session_key(unsigned char* shared_secret, int size, unsigned char** session_key);
void derive_iv(unsigned char* session_key, uint64_t seq_num, unsigned char** iv);

int aes_gcm_encrypt(unsigned char* pt, unsigned int pt_len, 
                    unsigned char* aad, unsigned int aad_len, 
                    unsigned char* key,
                    unsigned char* iv,
                    unsigned char** ct, unsigned int* ct_len,
                    unsigned char** tag);
int aes_gcm_decrypt(unsigned char* ct, unsigned int ct_len, 
                    unsigned char* aad, unsigned int aad_len,
                    unsigned char* tag, 
                    unsigned char* key,
                    unsigned char* iv,
                    unsigned char** pt, unsigned int* pt_len);

int dhe_procedure_server(int socket, unsigned char** ssecret, size_t* ssecret_len, char* dhparam_path, EVP_PKEY* server_privatekey);

#endif