#include <stdio.h>

#include "libs/common/openssl_utils.h"
#include "libs/common/utils.h"
#include "libs/server/openssl_server.h"

#define USERS_PATH          "res/users_info/"
#define USERS_KEYS_PATH     "res/keys/users/"
#define SERVER_KEYS_PATH    "res/keys/server/"
#define MAX_INPUT_LEN       100
#define MAX_PATH_LEN        200

int main() {
    char files_password[MAX_INPUT_LEN];
    char privkey_file[MAX_INPUT_LEN] = USERS_KEYS_PATH;
    char pubkey_file[MAX_INPUT_LEN] = USERS_KEYS_PATH;

    get_password(files_password, sizeof(files_password), "files password: ");
    EVP_PKEY* priv_key = NULL;
    priv_key = get_private_key("files", files_password, SERVER_KEYS_PATH);
    if(!priv_key) {
        printf("Wrong password\n");
        return 1;
    }

    char* username = malloc(MAX_INPUT_LEN);
    char* password = malloc(MAX_INPUT_LEN);
    memset(username, 0, MAX_INPUT_LEN);
    memset(password, 0, MAX_INPUT_LEN);

    printf("Users creation utility\n");

    // username
    printf("username: ");
    scanf("%s", username);
    // remove newlines
    char c;
    while ((c = getchar()) != '\n' && c != EOF);

    // password
    get_password(password, MAX_INPUT_LEN, "password: ");

    char path[MAX_PATH_LEN] = USERS_PATH;
    strcat(path, username);
    strcat(path, ".bin");

    printf("creating file in %s\n", path);

    // file format:
    //              1 Byte            MAX_INPUT_LEN  digest_size   2 Byte                             sig_len
    // /-----------------------------\   /------\   /---------\   /-----\   /-------------------------------------------------------------\
    // <is_first_login | keys_created> | username | H(password) | sig_len | Sign(H(<is_first_login | keys_created>, username, H(password)))

    int ret = write_user_info(1, 0, username, password, strlen(password), priv_key, USERS_PATH);
    
    EVP_PKEY_free(priv_key);
    if(!ret) {
        printf("Error while writing info\n");
        memset(username, 0, MAX_INPUT_LEN);
        memset(password, 0, MAX_INPUT_LEN);
        return 1;
    }

    strcat(privkey_file, username);
    strcat(privkey_file, "_private.pem");
    strcat(pubkey_file, username);
    strcat(pubkey_file, "_public.pem");

    if(remove(privkey_file) == 0) {
        printf("removed old private key\n");
    }
    if(remove(pubkey_file) == 0) {
        printf("removed old public key\n");
    }

    printf("done\n");

    return 0;
}