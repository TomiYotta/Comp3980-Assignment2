/* ELF Inspector Client
 * Sends ELF binary files to server over Unix domain sockets
 *
 * Author: Tommy Nguyen
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>


/* Program constants */
enum ProgramConstants {
    EXIT_SUCCESS_CODE  = 0,
    EXIT_FAILURE_CODE  = 1,
    REQUIRED_ARGC      = 3,
    MAX_FILE_SIZE      = 10485760,  /* 10 MB maximum file size */
    MAX_RESPONSE_SIZE  = 4096
};

/* Protocol constants */
enum ProtocolConstants {
    REQUEST_HEADER_SIZE    = 8,  /* 4 bytes filename length + 4 bytes file size */
    RESPONSE_HEADER_SIZE   = 4,
    FILENAME_HEADER_OFFSET = 0,
    FILESIZE_HEADER_OFFSET = 4
};


/* Logging helper function */
static void log_error(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void log_error(const char *fmt, ...) {
    va_list args;
    fprintf(stderr, "[ERROR] ");
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fprintf(stderr, "\n");
}

#define LOG_ERROR log_error

/* Function declarations */
static bool validate_file(const char *filename, struct stat *file_stat);
static unsigned char* read_file_contents(const char *filename, size_t *file_size);
static bool send_request(int socket_fd, const char *filename, const unsigned char *file_data, size_t file_size);
static bool receive_response(int socket_fd);
static ssize_t read_exact(int socket_fd, unsigned char *buffer, size_t length);
static ssize_t write_all(int socket_fd, const unsigned char *buffer, size_t length);

/* Read exact number of bytes from socket, handling short reads */
static ssize_t read_exact(int socket_fd, unsigned char *buffer, size_t length) {
    ssize_t total_read;

    total_read = 0;

    while ((size_t)total_read < length) {
        ssize_t bytes_read;

        bytes_read = read(socket_fd, buffer + total_read, length - (size_t)total_read);
        if (bytes_read == 0) {
            return total_read;
        }
        if (bytes_read < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }

        total_read += bytes_read;
    }

    return total_read;
}

/* Write all bytes to socket, handling short writes */
static ssize_t write_all(int socket_fd, const unsigned char *buffer, size_t length) {
    ssize_t total_written;

    total_written = 0;

    while ((size_t)total_written < length) {
        ssize_t bytes_written;

        bytes_written = write(socket_fd, buffer + total_written, length - (size_t)total_written);
        if (bytes_written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (bytes_written == 0) {
            return -1;
        }

        total_written += bytes_written;
    }

    return total_written;
}

/* Validate file exists and is regular */
static bool validate_file(const char *filename, struct stat *file_stat) {
    if (stat(filename, file_stat) < 0) {
        LOG_ERROR("Failed to stat file '%s': %s", filename, strerror(errno));
        return false;
    }

    if (!S_ISREG(file_stat->st_mode)) {
        LOG_ERROR("Not a regular file: %s", filename);
        return false;
    }

    if (file_stat->st_size == 0) {
        LOG_ERROR("File is empty: %s", filename);
        return false;
    }

    if (file_stat->st_size > MAX_FILE_SIZE) {
        LOG_ERROR("File too large (max %d bytes): %s", MAX_FILE_SIZE, filename);
        return false;
    }

    return true;
}

/* Read entire file into memory using short read safe loop */
static unsigned char* read_file_contents(const char *filename, size_t *file_size) {
    int file_descriptor;
    struct stat file_stat;
    unsigned char *buffer;
    ssize_t total_read;

    if (!validate_file(filename, &file_stat)) {
        return NULL;
    }

    file_descriptor = open(filename, O_RDONLY | O_CLOEXEC);
    if (file_descriptor < 0) {
        LOG_ERROR("Failed to open file '%s': %s", filename, strerror(errno));
        return NULL;
    }

    *file_size = (size_t)file_stat.st_size;
    buffer = malloc(*file_size);
    if (buffer == NULL) {
        LOG_ERROR("Failed to allocate %zu bytes for file", *file_size);
        close(file_descriptor);
        return NULL;
    }

    total_read = 0;
    while ((size_t)total_read < *file_size) {
        ssize_t bytes_read;

        bytes_read = read(file_descriptor, buffer + total_read, *file_size - (size_t)total_read);
        if (bytes_read == 0) {
            break;
        }
        if (bytes_read < 0) {
            if (errno == EINTR) {
                continue;
            }
            LOG_ERROR("Failed to read file '%s': %s", filename, strerror(errno));
            free(buffer);
            close(file_descriptor);
            return NULL;
        }

        total_read += bytes_read;
    }

    close(file_descriptor);

    if ((size_t)total_read != *file_size) {
        LOG_ERROR("Failed to read complete file (expected %zu, got %zd)", *file_size, total_read);
        free(buffer);
        return NULL;
    }

    return buffer;
}

/* Send request to server with explicit network byte order */
static bool send_request(int socket_fd, const char *filename, const unsigned char *file_data, size_t file_size) {
    unsigned char request_header[REQUEST_HEADER_SIZE];
    uint32_t filename_length;
    uint32_t file_size_32;
    uint32_t filename_length_net;
    uint32_t file_size_net;
    size_t filename_len;

    filename_len = strlen(filename);
    if (filename_len > UINT32_MAX) {
        LOG_ERROR("Filename too long");
        return false;
    }
    filename_length = (uint32_t)filename_len;

    if (file_size > UINT32_MAX) {
        LOG_ERROR("File size too large");
        return false;
    }
    file_size_32 = (uint32_t)file_size;

    /* Use network byte order for protocol fields */
    filename_length_net = htonl(filename_length);
    file_size_net = htonl(file_size_32);

    memcpy(request_header + FILENAME_HEADER_OFFSET, &filename_length_net, sizeof(filename_length_net));
    memcpy(request_header + FILESIZE_HEADER_OFFSET, &file_size_net, sizeof(file_size_net));

    if (write_all(socket_fd, request_header, REQUEST_HEADER_SIZE) < 0) {
        LOG_ERROR("Failed to write request header: %s", strerror(errno));
        return false;
    }

    if (write_all(socket_fd, (const unsigned char *)filename, filename_length) < 0) {
        LOG_ERROR("Failed to write filename: %s", strerror(errno));
        return false;
    }

    if (write_all(socket_fd, file_data, file_size) < 0) {
        LOG_ERROR("Failed to write file data: %s", strerror(errno));
        return false;
    }

    shutdown(socket_fd, SHUT_WR);

    return true;
}

/* Receive and print response from server */
static bool receive_response(int socket_fd) {
    unsigned char response_header[RESPONSE_HEADER_SIZE];
    uint32_t response_length_net;
    uint32_t response_length;
    char *response_buffer;
    ssize_t bytes_read;

    bytes_read = read_exact(socket_fd, response_header, sizeof(response_header));
    if (bytes_read != (ssize_t)sizeof(response_header)) {
        LOG_ERROR("Failed to read response header (got %zd bytes)", bytes_read);
        return false;
    }

    memcpy(&response_length_net, response_header, sizeof(response_length_net));
    response_length = ntohl(response_length_net);

    if (response_length == 0 || response_length > MAX_RESPONSE_SIZE) {
        LOG_ERROR("Invalid response length: %u", response_length);
        return false;
    }

    response_buffer = malloc(response_length + 1);
    if (response_buffer == NULL) {
        LOG_ERROR("Failed to allocate %u bytes for response", response_length);
        return false;
    }

    bytes_read = read_exact(socket_fd, (unsigned char *)response_buffer, response_length);
    if (bytes_read != (ssize_t)response_length) {
        LOG_ERROR("Failed to read response data (expected %u, got %zd)", response_length, bytes_read);
        free(response_buffer);
        return false;
    }

    response_buffer[response_length] = '\0';
    printf("%s", response_buffer);

    free(response_buffer);
    return true;
}

/* Main entry point */
int main(const int argc, char *argv[]) {
    const char *socket_path;
    const char *filename;
    int client_socket;
    struct sockaddr_un server_addr;
    unsigned char *file_data;
    size_t file_size;
    bool success;

    signal(SIGPIPE, SIG_IGN);

    if (argc != REQUIRED_ARGC) {
        fprintf(stderr, "Usage: %s <socket_path> <filename>\n", argv[0]);
        return EXIT_FAILURE_CODE;
    }

    socket_path = argv[1];
    filename = argv[2];

    file_data = read_file_contents(filename, &file_size);
    if (file_data == NULL) {
        return EXIT_FAILURE_CODE;
    }

    client_socket = socket(AF_UNIX, SOCK_STREAM, 0);
    if (client_socket < 0) {
        LOG_ERROR("Failed to create socket: %s", strerror(errno));
        free(file_data);
        return EXIT_FAILURE_CODE;
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sun_family = AF_UNIX;
    strncpy(server_addr.sun_path, socket_path, sizeof(server_addr.sun_path) - 1);

    if (connect(client_socket, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        LOG_ERROR("Failed to connect to server at '%s': %s", socket_path, strerror(errno));
        close(client_socket);
        free(file_data);
        return EXIT_FAILURE_CODE;
    }

    success = send_request(client_socket, filename, file_data, file_size);
    if (!success) {
        close(client_socket);
        free(file_data);
        return EXIT_FAILURE_CODE;
    }

    success = receive_response(client_socket);

    close(client_socket);
    free(file_data);

    return success ? EXIT_SUCCESS_CODE : EXIT_FAILURE_CODE;
}
