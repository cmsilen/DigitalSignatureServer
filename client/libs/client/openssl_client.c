#include "openssl_client.h"

int dhe_procedure_client(int socket, unsigned char** ssecret, size_t* ssecret_len, char* dhparams_path, EVP_PKEY* server_publickey) {
    EVP_PKEY* dh_params = NULL;
    BIO* bio = NULL;

    // open dh params file
    bio = BIO_new_file(dhparams_path, "r");
    if(!bio) {
        LOG_ERR1("Can't open %s", dhparams_path);
        return 0;
    }

    // read dh params
    dh_params = PEM_read_bio_Parameters(bio, NULL);
    BIO_free(bio);
    if(!dh_params) {
        LOG_ERR1("Can't read %s", dhparams_path);
        return 0;
    }

    // context for key generation and generation
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(dh_params, NULL);
    EVP_PKEY* private_k = NULL;
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &private_k);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(dh_params);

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

    // export public key
    BIO* pub_bio = BIO_new(BIO_s_mem());
    if (!PEM_write_bio_PUBKEY(pub_bio, private_k)) {
        LOG_ERR("Can't write public key to BIO");
        EVP_PKEY_free(private_k);
        BIO_free(peer_bio);
        return 0;
    }
    uint8_t* pem_pub_self_buffer = NULL;
    uint32_t pem_pub_self_len = BIO_get_mem_data(pub_bio, &pem_pub_self_buffer);

    // sending pub key
    send(socket, &pem_pub_self_len, sizeof(pem_pub_self_len), 0);
    send(socket, pem_pub_self_buffer, pem_pub_self_len, 0);


    // receiving signature on dhe pub keys
    unsigned int signature_len;
    nbytes = recv(socket, &signature_len, sizeof(signature_len), 0);
    if(nbytes <= 0) {
        LOG_ERR("socket error, aborting dhe...");
        free(pem_pub_peer_buffer);
        free(pem_pub_self_buffer);
        EVP_PKEY_free(private_k);
        EVP_PKEY_free(peer_pub_k);
        BIO_free(pub_bio);
        BIO_free(peer_bio);
        return 0;
    }
    unsigned char* signature = malloc(signature_len);
    nbytes = recv(socket, signature, signature_len, 0);
    if(nbytes <= 0) {
        LOG_ERR("socket error, aborting dhe...");
        free(signature);
        free(pem_pub_peer_buffer);
        EVP_PKEY_free(private_k);
        EVP_PKEY_free(peer_pub_k);
        BIO_free(pub_bio);
        BIO_free(peer_bio);
        return 0;
    }

    // verify signature
    EVP_MD_CTX* sign_ctx = EVP_MD_CTX_new();
    EVP_VerifyInit(sign_ctx, EVP_sha256());
    EVP_VerifyUpdate(sign_ctx, pem_pub_peer_buffer, pem_pub_peer_len);
    EVP_VerifyUpdate(sign_ctx, pem_pub_self_buffer, pem_pub_self_len);
    int ret = EVP_VerifyFinal(sign_ctx, signature, signature_len, server_publickey);
    BIO_free(pub_bio);
    BIO_free(peer_bio);

    EVP_PKEY_free(private_k);
    EVP_PKEY_free(peer_pub_k);
    free(pem_pub_peer_buffer);
    free(signature);
    EVP_MD_CTX_free(sign_ctx);
    EVP_PKEY_CTX_free(ctx_drv);

    if(!ret) {
        LOG_ERR("Signature verification failed!");
        return 0;
    }
    return 1;
}

int file_digest(char* filename, unsigned char** digest) {
    FILE* file = fopen(filename, "r");
    if(!file) {
        return 0;
    }

    unsigned int digest_size = EVP_MD_size(EVP_sha256());
    *digest = malloc(digest_size);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);

    int read_len;
    unsigned char buffer[FILE_BUFFER_SIZE];
    while ((read_len = fread(buffer, 1, FILE_BUFFER_SIZE, file)) > 0) {
        EVP_DigestUpdate(ctx, buffer, read_len);
    }

    EVP_DigestFinal_ex(ctx, *digest, &digest_size);
    EVP_MD_CTX_free(ctx);
    return 1;
}

EVP_PKEY* get_public_key(char* username, char* path) {
    char public_path[200] = "";
    strcat(public_path, path);
    strcat(public_path, username);
    strcat(public_path, ".pem");

    // recovering public key
    FILE* pub_key_file = fopen(public_path, "r");
    if(!pub_key_file) {
        return NULL;
    }
    EVP_PKEY* key = PEM_read_PUBKEY(pub_key_file, NULL, NULL, NULL);
    fclose(pub_key_file);
    return key;
}

int verify_signature(unsigned char* doc_digest, int doc_digest_len, unsigned char* signature, int signature_len, EVP_PKEY* pub_key) {
    // verify signature
    EVP_MD_CTX* sign_ctx = EVP_MD_CTX_new();
    EVP_VerifyInit(sign_ctx, EVP_sha256());
    EVP_VerifyUpdate(sign_ctx, doc_digest, doc_digest_len);
    int ret = EVP_VerifyFinal(sign_ctx, signature, signature_len, pub_key);
    EVP_MD_CTX_free(sign_ctx);
    return ret;
}