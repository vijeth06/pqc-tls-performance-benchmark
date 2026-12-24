#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    double tcp_connect_ms;
    double tls_handshake_ms;
    double application_transaction_ms;
    double total_process_ms;
} timing_result;

static FILE *keylog_file = NULL;

static void close_keylog_file(void) {
    if (keylog_file != NULL) {
        fclose(keylog_file);
        keylog_file = NULL;
    }
}

static void keylog_callback(const SSL *ssl, const char *line) {
    (void)ssl;
    if (keylog_file != NULL) {
        fprintf(keylog_file, "%s\n", line);
        fflush(keylog_file);
    }
}

static double elapsed_ms(struct timespec start, struct timespec end) {
    return (double)(end.tv_sec - start.tv_sec) * 1000.0 +
           (double)(end.tv_nsec - start.tv_nsec) / 1000000.0;
}

static void print_json_error(const char *stage, const char *message) {
    printf("{\"status\":\"failed\",\"failure_stage\":\"%s\",\"error_message\":\"",
           stage);
    for (const unsigned char *p = (const unsigned char *)message; *p; ++p) {
        if (*p == '\\' || *p == '"') {
            putchar('\\');
        }
        if (*p >= 32) {
            putchar(*p);
        } else {
            putchar(' ');
        }
    }
    printf("\"}\n");
}

int main(int argc, char **argv) {
    if (argc != 8) {
        fprintf(stderr,
                "usage: %s host port cafile peer_name tls_group keylog_file request\n",
                argv[0]);
        return 2;
    }

    struct timespec process_start;
    struct timespec tcp_start;
    struct timespec tcp_end;
    struct timespec handshake_start;
    struct timespec handshake_end;
    struct timespec app_start;
    struct timespec app_end;
    struct timespec process_end;
    timing_result timing = {0.0, 0.0, 0.0, 0.0};
    char *host = argv[1];
    char *port = argv[2];
    char *cafile = argv[3];
    char *peer_name = argv[4];
    char *tls_group = argv[5];
    char *keylog_path = argv[6];
    char *request = argv[7];

    clock_gettime(CLOCK_MONOTONIC, &process_start);

    if (keylog_path[0] != '\0') {
        int keylog_fd = open(
            keylog_path,
            O_WRONLY | O_CREAT | O_EXCL,
            S_IRUSR | S_IWUSR
        );
        if (keylog_fd < 0) {
            print_json_error("keylog", "Unable to open TLS key-log file");
            return 1;
        }
        if (fchmod(keylog_fd, S_IRUSR | S_IWUSR) != 0) {
            close(keylog_fd);
            unlink(keylog_path);
            print_json_error("keylog", "Unable to restrict TLS key-log permissions");
            return 1;
        }
        keylog_file = fdopen(keylog_fd, "w");
        if (keylog_file == NULL) {
            close(keylog_fd);
            unlink(keylog_path);
            print_json_error("keylog", "Unable to initialize TLS key-log file");
            return 1;
        }
        atexit(close_keylog_file);
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        print_json_error("tls_context", "SSL_CTX_new failed");
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_load_verify_locations(ctx, cafile, NULL) != 1) {
        print_json_error("certificate", "Unable to load CA file");
        SSL_CTX_free(ctx);
        return 1;
    }
    if (SSL_CTX_set1_groups_list(ctx, tls_group) != 1) {
        print_json_error("configuration", "Unable to set TLS group");
        SSL_CTX_free(ctx);
        return 1;
    }
    if (keylog_file != NULL) {
        SSL_CTX_set_keylog_callback(ctx, keylog_callback);
    }

    struct addrinfo hints;
    struct addrinfo *result = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &result) != 0) {
        print_json_error("tcp_dns", "Unable to resolve host");
        SSL_CTX_free(ctx);
        return 1;
    }

    int sock = -1;
    struct addrinfo *address;
    clock_gettime(CLOCK_MONOTONIC, &tcp_start);
    for (address = result; address != NULL; address = address->ai_next) {
        sock = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (sock < 0) {
            continue;
        }
        struct timeval timeout;
        timeout.tv_sec = 30;
        timeout.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        if (connect(sock, address->ai_addr, address->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }
    clock_gettime(CLOCK_MONOTONIC, &tcp_end);
    freeaddrinfo(result);
    if (sock < 0) {
        print_json_error("tcp_connect", "TCP connection failed");
        SSL_CTX_free(ctx);
        return 1;
    }
    timing.tcp_connect_ms = elapsed_ms(tcp_start, tcp_end);

    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
        print_json_error("tls_context", "SSL_new failed");
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL_set_fd(ssl, sock);
    X509_VERIFY_PARAM *verify_param = SSL_get0_param(ssl);
    struct in_addr ipv4;
    struct in6_addr ipv6;
    int peer_validation_set;
    if (inet_pton(AF_INET, peer_name, &ipv4) == 1) {
        peer_validation_set =
            X509_VERIFY_PARAM_set1_ip_asc(verify_param, peer_name);
    } else if (inet_pton(AF_INET6, peer_name, &ipv6) == 1) {
        peer_validation_set =
            X509_VERIFY_PARAM_set1_ip_asc(verify_param, peer_name);
    } else {
        peer_validation_set =
            X509_VERIFY_PARAM_set1_host(verify_param, peer_name, 0);
    }
    if (peer_validation_set != 1) {
        print_json_error("certificate", "Unable to set peer identity verification");
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL_set_tlsext_host_name(ssl, peer_name);

    clock_gettime(CLOCK_MONOTONIC, &handshake_start);
    int handshake = SSL_connect(ssl);
    clock_gettime(CLOCK_MONOTONIC, &handshake_end);
    if (handshake != 1) {
        unsigned long ssl_error = ERR_get_error();
        char buffer[256];
        ERR_error_string_n(ssl_error, buffer, sizeof(buffer));
        print_json_error("tls_handshake", buffer);
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        close_keylog_file();
        return 1;
    }
    timing.tls_handshake_ms = elapsed_ms(handshake_start, handshake_end);

    clock_gettime(CLOCK_MONOTONIC, &app_start);
    size_t request_length = strlen(request);
    if (SSL_write(ssl, request, (int)request_length) != (int)request_length) {
        print_json_error("application_transaction", "TLS application write failed");
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        close_keylog_file();
        return 1;
    }
    char response[4096];
    int bytes_received = 0;
    for (;;) {
        int response_length =
            SSL_read(ssl, response, (int)sizeof(response) - 1);
        if (response_length > 0) {
            bytes_received += response_length;
            continue;
        }
        int ssl_read_error = SSL_get_error(ssl, response_length);
        if (ssl_read_error == SSL_ERROR_ZERO_RETURN) {
            break;
        }
        break;
    }
    clock_gettime(CLOCK_MONOTONIC, &app_end);
    if (bytes_received <= 0) {
        print_json_error("application_transaction", "TLS application read failed");
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        close_keylog_file();
        return 1;
    }

    timing.application_transaction_ms =
        elapsed_ms(app_start, app_end);
    clock_gettime(CLOCK_MONOTONIC, &process_end);
    timing.total_process_ms = elapsed_ms(process_start, process_end);

    const char *tls_version = SSL_get_version(ssl);
    const SSL_CIPHER *current_cipher = SSL_get_current_cipher(ssl);
    const char *cipher =
        current_cipher ? SSL_CIPHER_get_name(current_cipher) : "unknown";
    const char *group = SSL_get0_group_name(ssl);
    X509 *peer_certificate = SSL_get_peer_certificate(ssl);
    int signature_nid = peer_certificate
        ? X509_get_signature_nid(peer_certificate)
        : 0;
    const char *signature = signature_nid
        ? OBJ_nid2sn(signature_nid)
        : "unknown";
    if (peer_certificate != NULL) {
        X509_free(peer_certificate);
    }

    printf(
        "{\"status\":\"success\",\"tcp_connect_ms\":%.6f,"
        "\"tls_handshake_ms\":%.6f,"
        "\"application_transaction_ms\":%.6f,"
        "\"total_process_ms\":%.6f,"
        "\"negotiated_tls_version\":\"%s\","
        "\"negotiated_cipher\":\"%s\","
        "\"negotiated_tls_group\":\"%s\","
        "\"negotiated_signature\":\"%s\"}\n",
        timing.tcp_connect_ms,
        timing.tls_handshake_ms,
        timing.application_transaction_ms,
        timing.total_process_ms,
        tls_version ? tls_version : "unknown",
        cipher ? cipher : "unknown",
        group ? group : "unknown",
        signature ? signature : "unknown"
    );

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(ctx);
    close_keylog_file();
    return 0;
}
