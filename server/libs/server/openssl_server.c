#include "openssl_server.h"

int dhe_procedure_server(int socket, unsigned char** ssecret, size_t* ssecret_len, char* dhparam_path, EVP_PKEY* server_privatekey) {
    EVP_PKEY* dh_params = NULL;
    BIO* bio = NULL;

    // open dh params file
    bio = BIO_new_file(dhparam_path, "r");
    if(!bio) {
        LOG_ERR1("Can't open %s", dhparam_path);
        return 0;
    }

    // read dh params
    dh_params = PEM_read_bio_Parameters(bio, NULL);
    BIO_free(bio);
    if(!dh_params) {
        LOG_ERR1("Can't read %s", dhparam_path);
        return 0;
    }

    // context for key generation and generation
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(dh_params, NULL);
    EVP_PKEY* private_k = NULL;
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &private_k);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(dh_params);

    // export public key
    BIO* pub_bio = BIO_new(BIO_s_mem());
    if (!PEM_write_bio_PUBKEY(pub_bio, private_k)) {
        LOG_ERR("Can't write public key to BIO");
        EVP_PKEY_free(private_k);
        return 0;
    }
    uint8_t* pem_pub_self_buffer = NULL;
    uint32_t pem_pub_self_len = BIO_get_mem_data(pub_bio, &pem_pub_self_buffer);

    // sending pub key
    send(socket, &pem_pub_self_len, sizeof(pem_pub_self_len), 0);
    send(socket, pem_pub_self_buffer, pem_pub_self_len, 0);

    // receive peer pub key
    uint32_t pem_pub_peer_len;
    ssize_t nbytes;
    recv(socket, &pem_pub_peer_len, sizeof(pem_pub_peer_len), 0);
    uint8_t* pem_pub_peer_buffer = malloc(pem_pub_peer_len);
    nbytes = recv(socket, pem_pub_peer_buffer, pem_pub_peer_len, 0);

    if(nbytes <= 0) {
        LOG_ERR("socket error, aborting dhe...");
        free(pem_pub_peer_buffer);
        EVP_PKEY_free(private_k);
        BIO_free(pub_bio);
        return 0;
    }

    // peer pub key bio
    BIO* peer_bio = BIO_new_mem_buf(pem_pub_peer_buffer, pem_pub_peer_len);
    EVP_PKEY* peer_pub_k = PEM_read_bio_PUBKEY(peer_bio, NULL, NULL, NULL);

    // shared secret deriv context
    EVP_PKEY_CTX* ctx_drv = EVP_PKEY_CTX_new(private_k, NULL);
    EVP_PKEY_derive_init(ctx_drv);
    EVP_PKEY_derive_set_peer(ctx_drv, peer_pub_k);

    // shared secret derivation
    EVP_PKEY_derive(ctx_drv, NULL, ssecret_len);
    *ssecret = (unsigned char*) malloc(*ssecret_len);
    EVP_PKEY_derive(ctx_drv, *ssecret, ssecret_len);

    // signature of public keys
    unsigned char* signature;
    unsigned int signature_len;
    signature = malloc(EVP_PKEY_size(server_privatekey));
    EVP_MD_CTX* sign_ctx = EVP_MD_CTX_new();
    EVP_SignInit(sign_ctx, EVP_sha256());
    EVP_SignUpdate(sign_ctx, pem_pub_self_buffer, pem_pub_self_len);
    EVP_SignUpdate(sign_ctx, pem_pub_peer_buffer, pem_pub_peer_len);
    EVP_SignFinal(sign_ctx, signature, &signature_len, server_privatekey);
    EVP_MD_CTX_free(sign_ctx);

    // sending signature
    send(socket, &signature_len, sizeof(signature_len), 0);
    send(socket, signature, signature_len, 0);
    free(signature);
    BIO_free(pub_bio);
    BIO_free(peer_bio);

    EVP_PKEY_free(private_k);
    EVP_PKEY_free(peer_pub_k);
    free(pem_pub_peer_buffer);
    EVP_PKEY_CTX_free(ctx_drv);
    return 1;
}

int verify_user_password(unsigned char* password, unsigned char* digest) {
    unsigned char* rcv_pass_digest;
    int digest_size = EVP_MD_size(EVP_sha256());

    hash_data(password, strlen((char*)password), &rcv_pass_digest);
    int ret = CRYPTO_memcmp(rcv_pass_digest, digest, digest_size);
    free(rcv_pass_digest);
    return ret == 0;
}

int verify_user_info(uint8_t is_first_login, uint8_t keys_created, char* username, unsigned char* pass_digest, unsigned char* signature,
    uint16_t sig_len, EVP_PKEY* pub_key) {

    uint8_t first_byte = (is_first_login << 4) | keys_created;
    int digest_size = EVP_MD_size(EVP_sha256());
    int full_info_size = sizeof(first_byte) + MAX_INPUT_SIZE + digest_size;
    unsigned char* full_info = malloc(full_info_size);

    int offset = 0;
    memcpy(full_info + offset, &first_byte, sizeof(first_byte));
    offset += sizeof(first_byte);
    memcpy(full_info + offset, username, MAX_INPUT_SIZE);
    offset += MAX_INPUT_SIZE;
    memcpy(full_info + offset, pass_digest, digest_size);
    offset += digest_size;

    unsigned char* computed_digest;
    hash_data(full_info, full_info_size, &computed_digest);
    int ret = verify_signature(computed_digest, digest_size, signature, sig_len, pub_key);
    
    if (full_info) { memset(full_info, 0, full_info_size); free(full_info); }
    if (computed_digest) { memset(computed_digest, 0, digest_size); free(computed_digest); }
    return ret;
}

// password null terminated
int write_user_info(uint8_t is_first_login, uint8_t keys_created, char* username, char* password, int pass_len, EVP_PKEY* priv_key, char* dir_path) {
    // file format:
    //              1 Byte            MAX_INPUT_LEN  digest_size   2 Byte                             sig_len
    // /-----------------------------\   /------\   /---------\   /-----\   /-------------------------------------------------------------\
    // <is_first_login | keys_created> | username | H(password) | sig_len | Sign(H(<is_first_login | keys_created>, username, H(password)))
    char path[MAX_PATH_SIZE] = "";
    char file_user[MAX_INPUT_SIZE] = "";
    strcpy(file_user, username);
    strcat(path, dir_path);
    strcat(path, username);
    strcat(path, ".bin");
    FILE* info = fopen(path, "wb");
    if(!info) {
        LOG_INFO1("No info at %s", path);
        return 0;
    }
    uint8_t first_byte = (is_first_login << 4) | (keys_created);

    unsigned char* pass_digest;
    unsigned char* full_digest;
    int digest_size = EVP_MD_size(EVP_sha256());
    int full_info_size = sizeof(first_byte) + MAX_INPUT_SIZE + digest_size;

    hash_data((unsigned char*)password, pass_len, &pass_digest);

    unsigned char* full_info = malloc(full_info_size);
    int offset = 0;
    memcpy(full_info + offset, &first_byte, sizeof(first_byte));
    offset += sizeof(first_byte);
    memcpy(full_info + offset, file_user, MAX_INPUT_SIZE);
    offset += MAX_INPUT_SIZE;
    memcpy(full_info + offset, pass_digest, digest_size);
    offset += digest_size;

    hash_data(full_info, full_info_size, &full_digest);
    unsigned char* signature = NULL;
    uint16_t sig_len = sign(full_digest, digest_size, priv_key, &signature);

    fwrite(&first_byte, sizeof(first_byte), 1, info);
    fwrite(file_user, sizeof(unsigned char), MAX_INPUT_SIZE, info);
    fwrite(pass_digest, sizeof(unsigned char), digest_size, info);
    fwrite(&sig_len, sizeof(sig_len), 1, info);
    fwrite(signature, sizeof(unsigned char), sig_len, info);
    fclose(info);

    free(pass_digest);
    free(full_digest);
    free(signature);
    return 1;
}

int read_user_info(char* username, uint8_t* is_first_login, uint8_t* keys_created, char** file_user, unsigned char** pass_digest, 
    unsigned char** signature, uint16_t* sig_len, char* dir_path) {
    // file format:
    //              1 Byte            MAX_INPUT_LEN  digest_size   2 Byte                             sig_len
    // /-----------------------------\   /------\   /---------\   /-----\   /-------------------------------------------------------------\
    // <is_first_login | keys_created> | username | H(password) | sig_len | Sign(H(<is_first_login | keys_created>, username, H(password)))
    char path[MAX_PATH_SIZE] = "";
    strcat(path, dir_path);
    strcat(path, username);
    strcat(path, ".bin");
    FILE* info = fopen(path, "r");
    if(!info) {
        return 0;
    }
    *file_user = malloc(MAX_INPUT_SIZE + 1);
    memset(*file_user, 0, MAX_INPUT_SIZE);
    (*file_user)[MAX_INPUT_SIZE] = '\0';

    uint8_t first_byte;
    int digest_size = EVP_MD_size(EVP_sha256());
    *pass_digest = malloc(digest_size);
    fread(&first_byte, sizeof(first_byte), 1, info);
    fread(*file_user, sizeof(char), MAX_INPUT_SIZE, info);
    fread(*pass_digest, sizeof(unsigned char), digest_size, info);
    fread(sig_len, 2, 1, info);
    *signature = malloc(*sig_len);
    fread(*signature, sizeof(unsigned char), *sig_len, info);
    fclose(info);
    *is_first_login = (first_byte & 0x10) > 0;
    *keys_created = (first_byte & 0x01) > 0;

    return 1;
}

int create_keys(char* username, char* password, char* path) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pkey = NULL;
    char private_path[200] = "";
    char public_path[200] = "";

    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);
    EVP_PKEY_keygen(ctx, &pkey);

    strcat(private_path, path);
    strcat(private_path, username);
    strcat(private_path, "_private.pem");
    strcat(public_path, path);
    strcat(public_path, username);
    strcat(public_path, "_public.pem");

    // save private
    FILE *fp = fopen(private_path, "wb");
    int ret = PEM_write_PrivateKey(fp, pkey, EVP_aes_256_cbc(), (unsigned char*)password, strlen(password), NULL, NULL);
    fclose(fp);
    if(!ret) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // save public
    fp = fopen(public_path, "wb");
    ret = PEM_write_PUBKEY(fp, pkey);
    fclose(fp);

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ret == 1;
}

int delete_keys(char* username, char* path) {
    char private_path[200] = "";
    char public_path[200] = "";

    strcat(private_path, path);
    strcat(private_path, username);
    strcat(private_path, "_private.pem");
    strcat(public_path, path);
    strcat(public_path, username);
    strcat(public_path, "_public.pem");

    remove(private_path);
    return remove(public_path) == 0;
}

EVP_PKEY* get_public_key(char* username, char* path) {
    char public_path[200] = "";
    strcat(public_path, path);
    strcat(public_path, username);
    strcat(public_path, "_public.pem");

    // recovering public key
    FILE* pub_key_file = fopen(public_path, "r");
    if(!pub_key_file) {
        return NULL;
    }
    EVP_PKEY* key = PEM_read_PUBKEY(pub_key_file, NULL, NULL, NULL);
    fclose(pub_key_file);
    return key;
}

EVP_PKEY* get_private_key(char* username, char* password, char* path) {
    char private_path[200] = "";
    strcat(private_path, path);
    strcat(private_path, username);
    strcat(private_path, "_private.pem");

    // recovering private key
    FILE* priv_key_file = fopen(private_path, "r");
    if(!priv_key_file) {
        return NULL;
    }
    EVP_PKEY *pkey = PEM_read_PrivateKey(priv_key_file, NULL, NULL, password);
    fclose(priv_key_file);
    return pkey;
}

unsigned int sign(unsigned char* to_sign, int to_sign_len, EVP_PKEY* private_key, unsigned char** signature) {
    unsigned int signature_len;

    *signature = malloc(EVP_PKEY_size(private_key));
    EVP_MD_CTX* sign_ctx = EVP_MD_CTX_new();
    EVP_SignInit(sign_ctx, EVP_sha256());
    EVP_SignUpdate(sign_ctx, to_sign, to_sign_len);
    EVP_SignFinal(sign_ctx, *signature, &signature_len, private_key);
    EVP_MD_CTX_free(sign_ctx);

    return signature_len;
}

int verify_signature(unsigned char* info_digest, int info_digest_len, unsigned char* signature, int signature_len, EVP_PKEY* pub_key) {
    // verify signature
    EVP_MD_CTX* sign_ctx = EVP_MD_CTX_new();
    EVP_VerifyInit(sign_ctx, EVP_sha256());
    EVP_VerifyUpdate(sign_ctx, info_digest, info_digest_len);
    int ret = EVP_VerifyFinal(sign_ctx, signature, signature_len, pub_key);
    EVP_MD_CTX_free(sign_ctx);
    return ret == 1;
}