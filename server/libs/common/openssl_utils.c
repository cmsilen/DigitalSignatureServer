#include "openssl_utils.h"

unsigned int hash_data(unsigned char* data, int size, unsigned char** digest) {
    unsigned int digest_size = EVP_MD_size(EVP_sha256());
    EVP_MD_CTX* ctx;

    *digest = malloc(digest_size);
    ctx = EVP_MD_CTX_new();
    EVP_DigestInit(ctx, EVP_sha256());
    EVP_DigestUpdate(ctx, data, size);
    EVP_DigestFinal(ctx, *digest, &digest_size);

    EVP_MD_CTX_free(ctx);
    return digest_size;
}

void derive_session_key(unsigned char* shared_secret, int size, unsigned char** session_key) {
    unsigned char* digest;

    *session_key = malloc(SESSION_KEY_SIZE);
    unsigned int digest_len = hash_data(shared_secret, size, &digest);
    memcpy(*session_key, digest, SESSION_KEY_SIZE);
    memset(digest, 0, digest_len);
    free(digest);
}

void derive_iv(unsigned char* session_key, uint64_t seq_num, unsigned char** iv) {
    unsigned int digest_size = EVP_MD_size(EVP_sha256());
    unsigned char* digest = malloc(digest_size);
    EVP_MD_CTX* ctx;

    *iv = malloc(IV_SIZE);
    ctx = EVP_MD_CTX_new();
    EVP_DigestInit(ctx, EVP_sha256());
    EVP_DigestUpdate(ctx, session_key, SESSION_KEY_SIZE);
    EVP_DigestUpdate(ctx, &seq_num, sizeof(seq_num));
    EVP_DigestFinal(ctx, digest, &digest_size);

    memcpy(*iv, digest, IV_SIZE);
    memset(digest, 0, digest_size);
    free(digest);

    EVP_MD_CTX_free(ctx);
}

int aes_gcm_encrypt(unsigned char* pt, unsigned int pt_len, 
                             unsigned char* aad, unsigned int aad_len, 
                             unsigned char* key,
                             unsigned char* iv,
                             unsigned char** ct, unsigned int* ct_len,
                             unsigned char** tag) {
    
    EVP_CIPHER_CTX* ctx;
    int len = 0;
    unsigned char* ct_tmp = malloc(pt_len + EVP_CIPHER_block_size(EVP_aes_128_gcm()));
    *ct_len = 0;
    ctx = EVP_CIPHER_CTX_new();
    // init context
    if(!EVP_EncryptInit(ctx, EVP_aes_128_gcm(), key, iv)) {
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    // aad data
    if(!EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len)) {
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    // pt data
    if(!EVP_EncryptUpdate(ctx, ct_tmp, &len, pt, pt_len)) {
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    *ct_len = len;
    // finalize
    if(!EVP_EncryptFinal(ctx, ct_tmp + len, &len)) {
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    *ct_len += len;

    // get tag
    *tag = malloc(TAG_SIZE);
    if(!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG_SIZE, *tag)) {
        free(tag);
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    *ct = malloc(*ct_len);
    memcpy(*ct, ct_tmp, *ct_len);
    memset(ct_tmp, 0, pt_len + EVP_CIPHER_block_size(EVP_aes_128_gcm()));
    free(ct_tmp);
    EVP_CIPHER_CTX_free(ctx);
    return 1;
}

int aes_gcm_decrypt(unsigned char* ct, unsigned int ct_len, 
                    unsigned char* aad, unsigned int aad_len,
                    unsigned char* tag, 
                    unsigned char* key,
                    unsigned char* iv,
                    unsigned char** pt, unsigned int* pt_len) {
    EVP_CIPHER_CTX* ctx;
    int len, ret;
    
    // init context
    ctx = EVP_CIPHER_CTX_new();
    if(!ctx) {
        return 0;
    }
    if(!EVP_DecryptInit(ctx, EVP_aes_128_gcm(), key, iv)) {
        EVP_CIPHER_CTX_cleanup(ctx);
        return 0;
    }

    // aad data
    if(!EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len)) {
        EVP_CIPHER_CTX_cleanup(ctx);
        return 0;
    }

    // ct
    unsigned char* pt_tmp = malloc(ct_len);
    if(!EVP_DecryptUpdate(ctx, pt_tmp, &len, ct, ct_len)) {
        free(pt_tmp);
        EVP_CIPHER_CTX_cleanup(ctx);
        return 0;
    }
    *pt_len = len;

    // set rcvd tag
    if(!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG_SIZE, tag)) {
        memset(pt_tmp, 0, ct_len);
        free(pt_tmp);
        EVP_CIPHER_CTX_cleanup(ctx);
        return 0;
    }

    // finalize
    ret = EVP_DecryptFinal(ctx, pt_tmp + len, &len);
    EVP_CIPHER_CTX_cleanup(ctx);

    *pt_len += len;
    *pt = malloc(*pt_len);
    memcpy(*pt, pt_tmp, *pt_len);
    memset(pt_tmp, 0, ct_len);
    free(pt_tmp);
    EVP_CIPHER_CTX_cleanup(ctx);
    return ret > 0;
}