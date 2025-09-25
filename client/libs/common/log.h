#define LOG_INFO(str) printf("[INFO] ");\
    printf("%s\n", str)
#define LOG_INFO1(str, data) printf("[INFO] ");\
    printf(str, data);\
    printf("\n")
#define LOG_ERR(str) fprintf(stderr, "[ERR] ");\
    fprintf(stderr, str);\
    fprintf(stderr, "\n")
#define LOG_ERR1(str, data) printf("[ERR] ");\
    printf(str, data);\
    printf("\n")