gcc main.c libs/*/*.c -o main -I/opt/homebrew/opt/openssl@3/include -L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto -fsanitize=address
