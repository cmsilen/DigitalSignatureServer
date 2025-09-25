#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

#include "libs/common/dsspacket.h"
#include "libs/common/utils.h"
#include "libs/common/openssl_utils.h"
#include "libs/common/log.h"
#include "libs/server/threadlist.h"
#include "libs/server/openssl_server.h"

#define PORT                    8080
#define BUFFER_SIZE             1024
#define DH_PARAMS_PATH          "res/config/dhparam.pem"
#define SERVER_KEYS_PATH        "res/keys/server/"
#define USERS_INFO_PATH         "res/users_info/"
#define USERS_KEYS_PATH         "res/keys/users/"
#define INPUT_MAX_SIZE          100
#define PATH_MAX_SIZE           200

void* thread_function(void* arg);


int server_fd = -1;
threadlist tlist;
EVP_PKEY* server_privatekey;
EVP_PKEY* files_privatekey;
EVP_PKEY* files_publickey;


void handle_sigint(int sig) {
    printf("\nReceived CTRL-C (SIGINT). Closing...\n");

    if (server_fd != -1) {
        close(server_fd);
    }

    threadlist_element* next = tlist.head;
    threadlist tmp;
    threadlist_init(&tmp);
    pthread_mutex_lock(&tlist.lock);
    while(next) {
        threadlist_push(&tmp, next->thread, 0);
        close(next->assigned_socket);
        next = next->next;
    }
    pthread_mutex_unlock(&tlist.lock);
    next = tmp.head;
    printf("Waiting for threads termination...\n");
    while(next) {
        // waiting termination
        pthread_join(next->thread, NULL);
        next = next->next;
    }
    threadlist_delete(&tlist);
    threadlist_delete(&tmp);

    EVP_PKEY_free(server_privatekey);
    EVP_PKEY_free(files_privatekey);
    EVP_PKEY_free(files_publickey);
    server_privatekey = NULL;
    files_privatekey = NULL;
    files_publickey = NULL;
    
    printf("Goodbye!\n");
    exit(0);
}

int main() {
    // password check
    char password[INPUT_MAX_SIZE];
    get_password(password, sizeof(password), "handshake password: ");
    
    // loading private key for handshakes
    server_privatekey = get_private_key("server", password, SERVER_KEYS_PATH);
    memset(password, 0, sizeof(password));
    if(!server_privatekey) {
        LOG_ERR("Wrong password");
        return 1;
    }

    // loading private and public keys for files validation
    get_password(password, sizeof(password), "files password: ");
    files_privatekey = get_private_key("files", password, SERVER_KEYS_PATH);
    memset(password, 0, sizeof(password));
    if(!files_privatekey) {
        LOG_ERR("Wrong password");
        return 1;
    }
    files_publickey = get_public_key("files", SERVER_KEYS_PATH);
    if(!files_publickey) {
        LOG_ERR("Can't find files_public.pem");
        return 1;
    }

    int new_socket;
    struct sockaddr_in address;
    int addrlen = sizeof(address);

    // signal handler
    signal(SIGINT, handle_sigint);

    // listener socket
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
        perror("socket failed");
        exit(EXIT_FAILURE);
    }

    // address config
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);

    // binding
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("bind failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    // listening
    if (listen(server_fd, 3) < 0) {
        perror("listen");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    LOG_INFO1("Server listening on port %d...", PORT);
    threadlist_init(&tlist);

    while(1) {
        // waiting for connections
        new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t *)&addrlen);

        if (new_socket < 0) {
            perror("accept");
            close(server_fd);
            exit(EXIT_FAILURE);
        }

        LOG_INFO("New connection!");
        pthread_t thread;
        if (pthread_create(&thread, NULL, thread_function, &new_socket) != 0) {
            perror("pthread_create");
            exit(EXIT_FAILURE);
        }
        threadlist_push(&tlist, thread, new_socket);
    }
    close(server_fd);

    return 0;
}

typedef struct {
    int client_authenticated;
    uint64_t self_seq;
    uint64_t peer_seq;
} session_info;

int change_pass_procedure(int socket, session_info* session, unsigned char* session_key, char* username, char** new_pass);

int createkeys_procedure(int socket, session_info* session, unsigned char* session_key, char* username, char* password);
int deletekeys_procedure(int socket, session_info* session, unsigned char* session_key, char* username);
int getpublickey_procedure(int socket, session_info* session, unsigned char* session_key, char* target_user);
int signdoc_procedure(int socket, session_info* session, unsigned char* session_key, char* username, char* password, 
    unsigned char* doc_digest, int doc_digest_len);

#define CLOSE_SESSION() threadlist_remove_element(&tlist, pthread_self());\
    close(socket);\
    memset(shared_secret, 0, shared_secret_len);\
    free(shared_secret);\
    shared_secret = 0;\
    memset(session_key, 0, SESSION_KEY_SIZE);\
    free(session_key);\
    LOG_INFO1("socket %d closed", socket)

#define FREE_CREDENTIALS() memset(username, 0, user_len);\
    free(username);\
    memset(password, 0, pass_len);\
    free(password)

void* thread_function(void* arg) {
    int socket = *((int*)arg);
    uint8_t recv_buffer[BUFFER_SIZE];

    LOG_INFO1("Thread assigned to socket %d", socket);

    /****************************************************************************************
     *                        DHE HANDSHAKE + SERVER AUTHENTICATION                         *
     ****************************************************************************************/
    unsigned char* shared_secret;
    size_t shared_secret_len;
    if(!dhe_procedure_server(socket, &shared_secret, &shared_secret_len, DH_PARAMS_PATH, server_privatekey)) {
        LOG_ERR("DHE unsuccessful, aborting...");
        threadlist_remove_element(&tlist, pthread_self());
        close(socket);
        return NULL;
    }
    LOG_INFO("DHE successfull!");

    unsigned char* session_key;
    derive_session_key(shared_secret, shared_secret_len, &session_key);

    // session established
    session_info session;
    session.client_authenticated = 0;
    session.self_seq = 0;
    session.peer_seq = 0xff00000000000000;

    /****************************************************************************************
     *                                 CLIENT AUTHENTICATION                                *
     ****************************************************************************************/
    // receiving authentication packet
    dsspacket auth_packet;
    int res = dsspacket_encrypted_recv(socket, &auth_packet, session_key, session.peer_seq);
    if(res != 1) {
        if(res == -1) {
            LOG_ERR("Incoming packet too big");
        }
        else {
            LOG_ERR("Decryption error");
        }
        CLOSE_SESSION();
        return NULL;
    }
    session.peer_seq++;
    if(auth_packet.type != CLIENTAUTH_TYPE) {
        LOG_INFO("Client tried another operation before authentication");
        CLOSE_SESSION();
        return NULL;
    }
    // extracting auth info
    uint8_t user_len, pass_len;
    int offset = 0;
    char* username;
    unsigned char* password;

    memcpy(&user_len, auth_packet.payload + offset, sizeof(user_len));
    offset += sizeof(user_len);
    username = malloc(user_len + 1);
    memcpy(username, auth_packet.payload + offset, user_len);
    username[user_len] = '\0';
    offset+= user_len;
    memcpy(&pass_len, auth_packet.payload + offset, sizeof(pass_len));
    offset += sizeof(pass_len);
    password = malloc(pass_len + 1);
    memcpy(password, auth_packet.payload + offset, pass_len);
    password[pass_len] = '\0';
    dsspacket_free(&auth_packet);
    
    LOG_INFO1("User %s sent auth packet", username);

    // recovering user info, outcomes:
    // 0 -> not existent, 1 -> file error, 2 -> wrong pass, 3 -> ok, 4 -> ok change password
    uint8_t is_first_login;
    uint8_t keys_created;
    int digest_size = EVP_MD_size(EVP_sha256());
    char* file_user = NULL;
    unsigned char* pass_digest = NULL;
    unsigned char* signature = NULL;
    uint16_t sig_len = 0;
    res = read_user_info(username, &is_first_login, &keys_created, &file_user, &pass_digest, &signature, &sig_len, USERS_INFO_PATH);

    if(!res) {
        // user not existent
        LOG_INFO1("%s is inexistent", username);
        dsspacket resp;
        resp.length = 1;
        resp.type = AUTHRESP_TYPE;
        resp.payload = malloc(1);
        resp.payload[0] = 0;
        dsspacket_encrypted_send(socket, &resp, session_key, session.self_seq);
        session.self_seq++;
        dsspacket_free(&resp);
        CLOSE_SESSION();
        FREE_CREDENTIALS();
        return NULL;
    }

    // starting authentication
    if(!verify_user_password(password, pass_digest)) {
        // wrong password
        LOG_INFO1("%s inserted a wrong password", username);
        dsspacket resp;
        resp.length = 1;
        resp.type = AUTHRESP_TYPE;
        resp.payload = malloc(1);
        resp.payload[0] = 2;
        dsspacket_encrypted_send(socket, &resp, session_key, session.self_seq);
        session.self_seq++;
        dsspacket_free(&resp);
        CLOSE_SESSION();
        FREE_CREDENTIALS();
        free(pass_digest);
        free(signature);
        return NULL;
    }
    int same_user = strncmp(username, file_user, strlen(username)) == 0;
    if(!same_user) {
        printf("[ERR] %s file contains different user: %s\n", username, file_user);
    }
    if(!verify_user_info(is_first_login, keys_created, file_user, pass_digest, signature, sig_len, files_publickey) || !same_user) {
        // file error
        LOG_ERR1("%s file is corrupted", username);
        dsspacket resp;
        resp.length = 1;
        resp.type = AUTHRESP_TYPE;
        resp.payload = malloc(1);
        resp.payload[0] = 1;
        dsspacket_encrypted_send(socket, &resp, session_key, session.self_seq);
        session.self_seq++;
        dsspacket_free(&resp);
        CLOSE_SESSION();
        FREE_CREDENTIALS();
        free(pass_digest);
        free(signature);
        return NULL;
    }
    
    LOG_INFO1("%s authenticated!", username);
    dsspacket resp;
    resp.length = 1;
    resp.type = AUTHRESP_TYPE;
    resp.payload = malloc(1);
    resp.payload[0] = 3;
    if(is_first_login) {
        resp.payload[0] = 4;
    }
    dsspacket_encrypted_send(socket, &resp, session_key, session.self_seq);
    session.self_seq++;
    dsspacket_free(&resp);

    // client is authenticated
    if(!keys_created) {
        LOG_INFO1("%s has no keys created", username);
    }
    // changing password for first login
    if(is_first_login) {
        memset(password, 0, pass_len);
        free(password);
        if(!change_pass_procedure(socket, &session, session_key, file_user, (char**)&password)) {
            LOG_INFO1("%s failed change password procedure", username);
            CLOSE_SESSION();
            return NULL;
        }
        pass_len = strlen((char*)password);
        LOG_INFO1("%s changed password!", username);
    }
    free(pass_digest);
    free(signature);
    session.client_authenticated = 1;

    /****************************************************************************************
     *                                NORMAL OPERATION LOOP                                *
     ****************************************************************************************/
    while(1) {
        dsspacket packet;
        int ret = dsspacket_encrypted_recv(socket, &packet, session_key, session.peer_seq);
        session.peer_seq++;
        if(ret <= 0) {
            LOG_INFO1("%s disconnected", username);
            break;
        }

        uint8_t requested_op = packet.type;
        int end_session = 0;
        char* target_user = NULL;
        switch (requested_op) {
            case CREATEKEYS_TYPE:
                end_session = createkeys_procedure(socket, &session, session_key, username, (char*)password);
                break;

            case DELETEKEYS_TYPE:
                end_session = deletekeys_procedure(socket, &session, session_key, username);
                break;
            
            case GETPUBLICKEY_TYPE:
                target_user = malloc(packet.length + 1);
                memcpy(target_user, packet.payload, packet.length);
                target_user[packet.length] = '\0';
                end_session = getpublickey_procedure(socket, &session, session_key, target_user);
                break;

            case SIGNDOC_TYPE:
                end_session = signdoc_procedure(socket, &session, session_key, username, (char*)password, packet.payload, packet.length);
                break;
            
            default:
                LOG_ERR1("%s sent an invalid packet", username);
                end_session = 1;
                break;
        }

        dsspacket_free(&packet);
        if(end_session) {
            break;
        }
    }

    free(file_user);
    FREE_CREDENTIALS();
    CLOSE_SESSION();
    return NULL;
}

int change_pass_procedure(int socket, session_info* session, unsigned char* session_key, char* username, char** new_pass) {
    dsspacket packet;
    dsspacket_encrypted_recv(socket, &packet, session_key, session->peer_seq);
    session->peer_seq++;

    if(packet.type != NEWPASS_TYPE) {
        dsspacket_free(&packet);

        dsspacket resp;
        resp.type = NEWPASSRESP_TYPE;
        resp.length = 1;
        resp.payload = malloc(1);
        *resp.payload = 0;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 0;
    }

    write_user_info(0, 0, username, (char*)packet.payload, packet.length, files_privatekey, USERS_INFO_PATH);
    *new_pass = malloc(packet.length + 1);
    memset(*new_pass, 0, packet.length);
    memcpy(*new_pass, packet.payload, packet.length);
    (*new_pass)[packet.length] = '\0';

    dsspacket resp;
    resp.type = NEWPASSRESP_TYPE;
    resp.length = 1;
    resp.payload = malloc(1);
    *resp.payload = 1;
    dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
    session->self_seq++;
    dsspacket_free(&packet);
    dsspacket_free(&resp);
    return 1;
}

// returns if the thread needs to close the session
int createkeys_procedure(int socket, session_info* session, unsigned char* session_key, char* username, char* password) {
    uint8_t is_first_login, keys_created;
    char* file_user;
    unsigned char* pass_digest;
    unsigned char* signature;
    uint16_t sig_len;
    int ret = read_user_info(username, &is_first_login, &keys_created, &file_user, &pass_digest, &signature, &sig_len, USERS_INFO_PATH);
    if(!ret) {
        return 0;
    }
    free(file_user);
    free(pass_digest);
    free(signature);

    // 0 -> internal error, 1-> already created, 2-> created
    dsspacket resp;
    resp.type = CREATEKEYS_TYPE;
    resp.length = 1;
    resp.payload = malloc(1);

    if(keys_created) {
        // already created
        LOG_INFO1("%s tried to generate new keys, but they already exist", username);
        *resp.payload = 1;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 0;
    }
    ret = create_keys(username, password, USERS_KEYS_PATH);
    if(!ret) {
        // internal error
        LOG_INFO1("error trying to create %s's keys", username);
        *resp.payload = 0;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 1;
    }
    // created
    LOG_INFO1("%s's keys created", username);

    ret = write_user_info(is_first_login, 1, username, password, strlen(password), files_privatekey, USERS_INFO_PATH);
    if(!ret) {
        // internal error
        LOG_INFO1("error trying to write %s's info", username);
        *resp.payload = 0;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 1;
    }

    *resp.payload = 2;
    dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
    session->self_seq++;
    dsspacket_free(&resp);
    return 0;
}

// returns if the thread needs to close the session
// 0 -> internal error, 1 -> no keys created, 2 -> keys already deleted, 3 -> keys deleted
int deletekeys_procedure(int socket, session_info* session, unsigned char* session_key, char* username) {
    dsspacket resp;
    uint8_t is_first_login, keys_created;
    char* file_user;
    unsigned char* pass_digest;
    unsigned char* signature;
    uint16_t sig_len = 0;
    int ret = read_user_info(username, &is_first_login, &keys_created, &file_user, &pass_digest, &signature, &sig_len, USERS_INFO_PATH);

    resp.type = DELETEKEYS_TYPE;
    resp.length = 1;
    resp.payload = malloc(1);
    if(!ret) {
        // internal error
        LOG_INFO1("error trying to read %s's info", username);
        *resp.payload = 0;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 1;
    }

    if(!keys_created) {
        // no keys created
        LOG_INFO1("%s tried to delete inexistent keys", username);
        *resp.payload = 1;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 0;
    }

    ret = delete_keys(username, USERS_KEYS_PATH);
    if(!ret) {
        LOG_INFO1("%s tried to delete already deleted keys", username);
        *resp.payload = 2;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 0;
    }

    LOG_INFO1("%s's keys deleted", username);
    *resp.payload = 3;
    dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
    session->self_seq++;
    dsspacket_free(&resp);
    return 0;
}

// returns if the thread needs to close the session
// 0 -> internal error, 1 -> no key, 2 -> key in payload
int getpublickey_procedure(int socket, session_info* session, unsigned char* session_key, char* target_user) {
    dsspacket resp;
    resp.type = GETPUBLICKEY_TYPE;
    EVP_PKEY* key = get_public_key(target_user, USERS_KEYS_PATH);

    if(!key) {
        // no key
        LOG_INFO1("requested %s's public key, but none found", target_user);
        resp.length = 1;
        resp.payload = malloc(1);
        *resp.payload = 1;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 0;
    }

    BIO *bio = BIO_new(BIO_s_mem());
    if (!PEM_write_bio_PUBKEY(bio, key)) {
        // internal error
        LOG_INFO1("requested %s's public key, error in conversion", target_user);
        resp.length = 1;
        resp.payload = malloc(1);
        *resp.payload = 0;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        BIO_free(bio);
        return 1;
    }

    char *pem_data = NULL;
    long pem_len = BIO_get_mem_data(bio, &pem_data);

    // copy in packet, first byte defines if it is valid
    resp.length = pem_len;
    resp.payload = malloc(resp.length + 1);
    resp.payload[0] = 2;
    memcpy(resp.payload + 1, pem_data, pem_len);
    dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
    session->self_seq++;

    LOG_INFO1("%s's key has been requested", target_user);
    
    BIO_free(bio);
    EVP_PKEY_free(key);
    return 0;
}

// returns if the thread needs to close the session
// 0 -> internal error, 1 -> no keys, 2 -> signature in payload
int signdoc_procedure(int socket, session_info* session, unsigned char* session_key, char* username, char* password, 
    unsigned char* doc_digest, int doc_digest_len) {
    dsspacket resp;
    resp.type = SIGNDOC_TYPE;
    EVP_PKEY* priv_key = get_private_key(username, password, USERS_KEYS_PATH);
    if(!priv_key) {
        // no keys
        LOG_ERR1("%s tried to sign with no keys", username);
        resp.length = 1;
        resp.payload = malloc(1);
        resp.payload[0] = 1;
        dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
        session->self_seq++;
        dsspacket_free(&resp);
        return 0;
    }

    unsigned char* signature = NULL;
    resp.length = sign(doc_digest, doc_digest_len, priv_key, &signature) + 1;
    resp.payload = malloc(resp.length + 1);
    resp.payload[0] = 2;
    memcpy(resp.payload + 1, signature, resp.length - 1);
    dsspacket_encrypted_send(socket, &resp, session_key, session->self_seq);
    session->self_seq++;
    dsspacket_free(&resp);
    free(signature);
    EVP_PKEY_free(priv_key);
    LOG_INFO1("%s signed a document!", username);
    return 0;
}