#ifndef OPENSSL_SERVER_H
#define OPENSSL_SERVER_H

#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <arpa/inet.h>

#include "../common/log.h"
#include "../common/openssl_utils.h"

#ifndef MAX_INPUT_SIZE
#define MAX_INPUT_SIZE      100
#endif
#ifndef MAX_PATH_SIZE
#define MAX_PATH_SIZE      100
#endif

int dhe_procedure_server(int socket, unsigned char** ssecret, size_t* ssecret_len, char* dhparam_path, EVP_PKEY* server_privatekey);

int verify_user_password(unsigned char* password, unsigned char* digest);
int verify_user_info(uint8_t is_first_login, uint8_t keys_created, char* username, unsigned char* pass_digest, unsigned char* signature,
    uint16_t sig_len, EVP_PKEY* pub_key);
int write_user_info(uint8_t is_first_login, uint8_t keys_created, char* username, char* password, int pass_len, EVP_PKEY* priv_key, char* dir_path);
int read_user_info(char* username, uint8_t* is_first_login, uint8_t* keys_created, char** file_user, unsigned char** pass_digest, 
    unsigned char** signature, uint16_t* sig_len, char* dir_path);

int create_keys(char* username, char* password, char* path);
int delete_keys(char* username, char* path);
EVP_PKEY* get_public_key(char* username, char* path);
EVP_PKEY* get_private_key(char* username, char* password, char* path);

unsigned int sign(unsigned char* to_sign, int to_sign_len, EVP_PKEY* private_key, unsigned char** signature);
int verify_signature(unsigned char* info_digest, int info_digest_len, unsigned char* signature, int signature_len, EVP_PKEY* pub_key);

#endif