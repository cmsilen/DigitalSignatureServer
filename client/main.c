#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/evp.h>

#include "libs/common/utils.h"
#include "libs/common/openssl_utils.h"
#include "libs/common/dsspacket.h"
#include "libs/client/openssl_client.h"

#define LOG_INFO(str) printf("[INFO] ");\
    printf("%s\n", str)
#define LOG_INFO1(str, data) printf("[INFO] ");\
    printf(str, data);\
    printf("\n")
#define LOG_ERR(str) fprintf(stderr, "[ERR] ");\
    fprintf(stderr, str);\
    fprintf(stderr, "\n")

#define SERVER_PORT             8080
#define SERVER_ADDR             "127.0.0.1"
#define MAX_INPUT_SIZE          100
#define MAX_PATH_SIZE           100
#define DH_PARAMS_PATH          "res/dhparam.pem"
#define SERVER_PUBLICKEY_PATH   "res/server_public.pem"
#define SAVED_KEYS_PATH         "saved_keys/"
#define DOCUMENTS_PATH          "documents/"

EVP_PKEY* server_publickey;

int main() {
    int socket_fd;
    struct sockaddr_in server_addr;
    char username[MAX_INPUT_SIZE];
    char password[MAX_INPUT_SIZE];

    // recovering server public key
    server_publickey = get_public_key("server", "res/");

    // socket creation
    socket_fd = socket(AF_INET, SOCK_STREAM, 0);
    if(socket_fd < 0) {
        perror("socket");
        exit(EXIT_FAILURE);
    }

    // setting server address
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_ADDR, &server_addr.sin_addr) <= 0) {
        perror("inet_pton");
        exit(EXIT_FAILURE);
    }

    // connection
    if (connect(socket_fd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("connect");
        exit(EXIT_FAILURE);
    }
    LOG_INFO("Connected!");

    //dhe
    unsigned char* shared_secret;
    size_t shared_secret_len;
    if(!dhe_procedure_client(socket_fd, &shared_secret, &shared_secret_len, DH_PARAMS_PATH, server_publickey)) {
        LOG_ERR("DHE unsuccessful, aborting...");
        close(socket_fd);
        return 1;
    }
    LOG_INFO("DHE successfull!");

    unsigned char* session_key;
    derive_session_key(shared_secret, shared_secret_len, &session_key);

    // session now established
    uint64_t self_seq = 0xff00000000000000;
    uint64_t peer_seq = 0;

    // username
    printf("username: ");
    scanf("%s", username);
    // remove newlines
    char c;
    while ((c = getchar()) != '\n' && c != EOF);

    // password
    get_password(password, sizeof(password), "password: ");

    uint8_t user_len = strlen(username);
    uint8_t pass_len = strlen(password);
    
    dsspacket auth_packet;
    uint16_t offset = 0;
    auth_packet.type = CLIENTAUTH_TYPE;
    auth_packet.length = sizeof(user_len) + user_len + sizeof(pass_len) + pass_len;
    auth_packet.payload = malloc(auth_packet.length);
    memcpy(auth_packet.payload + offset, &user_len, sizeof(user_len));
    offset += sizeof(user_len);
    memcpy(auth_packet.payload + offset, username, user_len);
    offset += user_len;
    memcpy(auth_packet.payload + offset, &pass_len, sizeof(pass_len));
    offset += sizeof(pass_len);
    memcpy(auth_packet.payload + offset, password, pass_len);

    dsspacket_encrypted_send(socket_fd, &auth_packet, session_key, self_seq);
    self_seq++;

    dsspacket_free(&auth_packet);
    memset(password, 0, pass_len);
    dsspacket auth_resp;
    int ret = dsspacket_encrypted_recv(socket_fd, &auth_resp, session_key, peer_seq);
    peer_seq++;
    if(!ret) {
        LOG_INFO("Connection lost");
        close(socket_fd);
        return 0;
    }
    // 0 -> not existent, 1 -> file error, 2 -> wrong pass, 3 -> ok, 4 -> ok change password
    uint8_t result = *auth_resp.payload;
    switch (result) {
        case 0:
            LOG_ERR("Username not existent");
            close(socket_fd);
            return 0;
        case 1:
            LOG_ERR("Server internal error");
            close(socket_fd);
            return 0;
        case 2:
            LOG_ERR("Wrong password");
            close(socket_fd);
            return 0;
        case 3:
            LOG_INFO("Correctly authenticated!");
            break;
        case 4:
            LOG_INFO("First login detected, insert new password");
            break;
        
        default:
            LOG_ERR("Invalid response received");
            close(socket_fd);
            return 0;
    }

    if(result == 4) {
        char new_pass[MAX_INPUT_SIZE] = "";
        get_password(new_pass, sizeof(new_pass), "new password: ");

        dsspacket newpass_pack;
        newpass_pack.type = NEWPASS_TYPE;
        newpass_pack.length = strlen(new_pass);
        newpass_pack.payload = malloc(newpass_pack.length);
        memcpy(newpass_pack.payload, new_pass, newpass_pack.length);
        dsspacket_encrypted_send(socket_fd, &newpass_pack, session_key, self_seq);
        self_seq++;
        dsspacket_free(&newpass_pack);
        memset(new_pass, 0, sizeof(new_pass));

        dsspacket newpass_resp;
        ret = dsspacket_encrypted_recv(socket_fd, &newpass_resp, session_key, peer_seq);
        peer_seq++;
        if(!ret) {
            LOG_INFO("Connection lost");
            dsspacket_free(&newpass_resp);
            close(socket_fd);
            return 0;
        }
        if(newpass_resp.type != NEWPASSRESP_TYPE) {
            LOG_ERR("Invalid response received");
            dsspacket_free(&newpass_resp);
            close(socket_fd);
            return 0;
        }
        if(*newpass_resp.payload) {
            LOG_INFO("Password changed successfully");
            dsspacket_free(&newpass_resp);
        }
        else {
            LOG_ERR("Password change failed");
            dsspacket_free(&newpass_resp);
            close(socket_fd);
        }
    }
    
    char cmd[MAX_INPUT_SIZE];
    while(1) {
        printf("\n");
        memset(cmd, 0, MAX_INPUT_SIZE);
        printf(">");
        scanf("%s", cmd);
        // remove newlines
        char c;
        while ((c = getchar()) != '\n' && c != EOF);

        dsspacket req, resp;
        req.length = EVP_MD_size(EVP_sha256());
        req.payload = malloc(req.length);

        /****************************************************************************************
         *                                     CREATEKEYS                                       *
         *   Create a couple public-private keys associated to this account                     *
         ****************************************************************************************/
        if(strcmp(cmd, "CreateKeys") == 0) {
            req.type = CREATEKEYS_TYPE;
            dsspacket_encrypted_send(socket_fd, &req, session_key, self_seq);
            self_seq++;
            dsspacket_free(&req);
            ret = dsspacket_encrypted_recv(socket_fd, &resp, session_key, peer_seq);
            peer_seq++;
            if(ret <= 0 || resp.type != CREATEKEYS_TYPE) {
                resp.payload[0] = 0;
            }
            switch (resp.payload[0]) {
                case 0:
                    LOG_ERR("Server error");
                    break;
                case 1:
                    LOG_ERR("Keys already created");
                    break;
                case 2:
                    LOG_INFO("Keys created!");
                    break;
                default:
                    LOG_ERR("Invalid server response");
                    break;
            }
            if(ret > 0) {
                dsspacket_free(&resp);
            }
            continue;
        }
        /****************************************************************************************
         *                                      SIGNDOC                                         *
         *   Sign the specified document                                                        *
         ****************************************************************************************/
        if(strcmp(cmd, "SignDoc") == 0) {
            char filename[MAX_INPUT_SIZE] = "";
            char file_path[MAX_PATH_SIZE] = DOCUMENTS_PATH;
            req.type = SIGNDOC_TYPE;
            printf("file name: ");
            scanf("%s", filename);
            strcat(file_path, filename);
            // remove newlines
            char c;
            while ((c = getchar()) != '\n' && c != EOF);

            unsigned char* digest = NULL;
            ret = file_digest(file_path, &digest);
            if(!ret) {
                LOG_ERR1("%s not found", file_path);
                continue;
            }
            memcpy(req.payload, digest, req.length);
            dsspacket_encrypted_send(socket_fd, &req, session_key, self_seq);
            self_seq++;
            
            ret = dsspacket_encrypted_recv(socket_fd, &resp, session_key, peer_seq);
            peer_seq++;
            if(ret <= 0 || resp.type != SIGNDOC_TYPE) {
                resp.payload[0] = 0;
            }
            FILE* f;
            EVP_PKEY* self_key = get_public_key(username, SAVED_KEYS_PATH);
            char sig_path[MAX_PATH_SIZE] = DOCUMENTS_PATH;
            strcat(sig_path, filename);
            strcat(sig_path, ".bin");
            // 0 -> internal error, 1 -> no keys, 2 -> signature in payload
            switch (resp.payload[0]) {
                case 0:
                    LOG_ERR("Server error");
                    break;
                case 1:
                    LOG_ERR("You have no keys generated");
                    break;
                case 2:
                    LOG_INFO("Signature received, verifying...");
                    if(self_key) {
                        if(verify_signature(digest, req.length, resp.payload + 1, resp.length - 1, self_key)) {
                            LOG_INFO("Signature verified!");
                            EVP_PKEY_free(self_key);
                        }
                        else {
                            LOG_ERR("Wrong signature detected");
                            EVP_PKEY_free(self_key);
                            break;
                        }
                    }
                    else {
                        LOG_ERR("Can't verify signature, no key saved");
                    }
                    f = fopen(sig_path, "wb");
                    fwrite(resp.payload, 1, resp.length, f);
                    fclose(f);
                    LOG_INFO1("Signature saved in %s", sig_path);
                    break;

                default:
                    LOG_ERR("Invalid server response");
                    break;
            }
            free(digest);
            dsspacket_free(&req);
            dsspacket_free(&resp);
            continue;
        }
        /****************************************************************************************
         *                                   GETPUBLICKEY                                       *
         *   Save the specified user's public key                                               *
         ****************************************************************************************/
        if(strcmp(cmd, "GetPublicKey") == 0) {
            char target_user[MAX_INPUT_SIZE] = "";
            char* pem_pkey = NULL;
            printf("target user: ");
            scanf("%s", target_user);
            // remove newlines
            char c;
            while ((c = getchar()) != '\n' && c != EOF);

            dsspacket req1;
            req1.type = GETPUBLICKEY_TYPE;
            req1.length = strlen(target_user);
            req1.payload = malloc(req1.length);
            memcpy(req1.payload, target_user, req1.length);
            dsspacket_encrypted_send(socket_fd, &req1, session_key, self_seq);
            self_seq++;
            dsspacket_free(&req1);
            ret = dsspacket_encrypted_recv(socket_fd, &resp, session_key, peer_seq);
            peer_seq++;
            if(ret <= 0 || resp.type != GETPUBLICKEY_TYPE) {
                resp.payload[0] = 0;
            }
            char path[MAX_PATH_SIZE] = SAVED_KEYS_PATH;
            FILE* f;
            // 0 -> internal error, 1 -> no key, 2 -> key in payload
            switch (resp.payload[0]) {
                case 0:
                    LOG_ERR("Server error");
                    break;
                case 1:
                    LOG_ERR1("No key associated to %s", target_user);
                    break;
                case 2:
                    LOG_INFO1("%s's public key: ", target_user);
                    pem_pkey = malloc(resp.length);
                    memcpy(pem_pkey, resp.payload + 1, resp.length - 1);
                    pem_pkey[resp.length - 1] = '\0';
                    printf("%s\n", pem_pkey);
                    strcat(path, target_user);
                    strcat(path, ".pem");
                    f = fopen(path, "w");
                    if(!f) {
                        LOG_ERR1("error trying to save %s", path);
                    }
                    else {
                        fwrite(pem_pkey, resp.length - 1, sizeof(char), f);
                        fclose(f);
                        LOG_INFO1("Key saved in %s", path);
                    }

                    free(pem_pkey);
                    pem_pkey = NULL;
                    break;

                default:
                    LOG_ERR("Invalid server response");
                    break;
            }
            if(ret > 0) {
                dsspacket_free(&resp);
            }
            continue;
        }
        /****************************************************************************************
         *                                     DELETEKEYS                                       *
         *   Delete the couple public-private keys associated to this account                   *
         ****************************************************************************************/
        if(strcmp(cmd, "DeleteKeys") == 0) {
            req.type = DELETEKEYS_TYPE;
            dsspacket_encrypted_send(socket_fd, &req, session_key, self_seq);
            self_seq++;
            dsspacket_free(&req);
            ret = dsspacket_encrypted_recv(socket_fd, &resp, session_key, peer_seq);
            peer_seq++;
            if(ret <= 0 || resp.type != DELETEKEYS_TYPE) {
                resp.payload[0] = 0;
            }
            // 0 -> internal error, 1 -> no keys created, 2 -> keys already deleted, 3 -> keys deleted
            switch (resp.payload[0]) {
                case 0:
                    LOG_ERR("Server error");
                    break;
                case 1:
                    LOG_ERR("No keys created");
                    break;
                case 2:
                    LOG_INFO("Keys already deleted");
                    break;
                case 3:
                    LOG_INFO("Keys deleted");
                    break;
                default:
                    LOG_ERR("Invalid server response");
                    break;
            }
            if(ret > 0) {
                dsspacket_free(&resp);
            }
            continue;
        }


        if(strcmp(cmd, "help") == 0) {
            printf("---------- HELP ----------\n");
            printf("CreateKeys - create a couple public-private keys associated to this account\n");
            printf("SignDoc - sign the specified document\n");
            printf("GetPublicKey - save the specified user's public key\n");
            printf("DeleteKeys - delete the couple public-private keys associated to this account\n");
            printf("help - view commands and theis description\n");
            printf("exit - close the application\n");
            continue;
        }
        if(strcmp(cmd, "exit") == 0) {
            printf("Goodbye!\n");
            break;
        }
        printf("Unknown command, type help for available commands\n");
    }

    close(socket_fd);
    return 0;
}