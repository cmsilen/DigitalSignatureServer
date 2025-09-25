#ifndef OPENSSL_CLIENT_H
#define OPENSSL_CLIENT_H

#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <arpa/inet.h>

#include "../common/log.h"

#define FILE_BUFFER_SIZE 100

int dhe_procedure_client(int socket, unsigned char** ssecret, size_t* ssecret_len, char* dhparams_path, EVP_PKEY* server_publickey);

int file_digest(char* filename, unsigned char** digest);

EVP_PKEY* get_public_key(char* username, char* path);
int verify_signature(unsigned char* doc_digest, int doc_digest_len, unsigned char* signature, int signature_len, EVP_PKEY* pub_key);

#endif