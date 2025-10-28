/* ELF Inspector Server
 * Receives ELF binaries over Unix domain sockets and returns inspection results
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

/* ELF magic number bytes */
#define ELF_MAGIC_0 ((unsigned char)0x7F)
#define ELF_MAGIC_1 ((unsigned char)'E')
#define ELF_MAGIC_2 ((unsigned char)'L')
#define ELF_MAGIC_3 ((unsigned char)'F')

/* ELF identification field offsets */
enum ElfIdentOffsets {
    EI_MAG0      = 0,
    EI_MAG1      = 1,
    EI_MAG2      = 2,
    EI_MAG3      = 3,
    EI_CLASS     = 4,
    EI_DATA      = 5,
    EI_VERSION   = 6
};

/* ELF file constants */
enum ElfConstants {
    ELF_CLASS_32         = 1,
    ELF_CLASS_64         = 2,
    ELF_DATA_LITTLE      = 1,
    ELF_DATA_BIG         = 2,
    ELF_VERSION_CURRENT  = 1,
    MIN_ELF_HEADER_SIZE  = 64
};

/* ELF header field offsets */
enum ElfHeaderOffsets {
    EHDR_TYPE_OFFSET        = 16,
    EHDR_MACHINE_OFFSET     = 18,
    EHDR_VERSION_OFFSET     = 20,
    EHDR_ENTRY_OFFSET_64    = 24,
    EHDR_ENTRY_OFFSET_32    = 24
};

/* Bit shift amounts for byte swapping */
enum ByteShifts {
    BYTE_SHIFT_8   = 8,
    BYTE_SHIFT_24  = 24,
    BYTE_SHIFT_40  = 40,
    BYTE_SHIFT_56  = 56
};

/* Program constants */
enum ProgramConstants {
    EXIT_SUCCESS_CODE       = 0,
    EXIT_FAILURE_CODE       = 1,
    REQUIRED_ARGC           = 2,
    LISTEN_BACKLOG          = 5,
    MAX_FILE_SIZE           = 10485760,  /* 10 MB maximum file size */
    MAX_FILENAME_LENGTH     = 1024,
    MAX_RESPONSE_SIZE       = 4096,
    MIN_RESPONSE_SIZE       = 64,        /* Minimum buffer size for error messages */
    SOCKET_PERMISSIONS      = 0600
};

/* Protocol constants */
enum ProtocolConstants {
    REQUEST_HEADER_SIZE    = 8,  /* 4 bytes filename length + 4 bytes file size */
    RESPONSE_HEADER_SIZE   = 4,
    FILENAME_HEADER_OFFSET = 0,
    FILESIZE_HEADER_OFFSET = 4
};

/* Logging helper functions */
__attribute__((format(printf, 1, 2)))
static void log_error(const char *fmt, ...) {
    va_list args;
    fprintf(stderr, "[ERROR] ");
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fprintf(stderr, "\n");
}

__attribute__((format(printf, 1, 2)))
static void log_info(const char *fmt, ...) {
    va_list args;
    printf("[INFO] ");
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    printf("\n");
}

#define LOG_ERROR log_error
#define LOG_INFO log_info

/* Byte masks for 32-bit values */
static const uint32_t BYTE_MASK_LOW   = 0x000000ff;
static const uint32_t BYTE_MASK_2     = 0x0000ff00;
static const uint32_t BYTE_MASK_3     = 0x00ff0000;
static const uint32_t BYTE_MASK_HIGH  = 0xff000000;

/* Byte masks for 64-bit values */
static const uint64_t BYTE_MASK_LOW_64   = 0x00000000000000ffULL;
static const uint64_t BYTE_MASK_2_64     = 0x000000000000ff00ULL;
static const uint64_t BYTE_MASK_3_64     = 0x0000000000ff0000ULL;
static const uint64_t BYTE_MASK_4_64     = 0x00000000ff000000ULL;
static const uint64_t BYTE_MASK_5_64     = 0x000000ff00000000ULL;
static const uint64_t BYTE_MASK_6_64     = 0x0000ff0000000000ULL;
static const uint64_t BYTE_MASK_7_64     = 0x00ff000000000000ULL;
static const uint64_t BYTE_MASK_HIGH_64  = 0xff00000000000000ULL;




/* ELF file type values */
enum ElfFileType {
    ET_NONE  = 0,
    ET_REL   = 1,
    ET_EXEC  = 2,
    ET_DYN   = 3,
    ET_CORE  = 4
};

/* ELF machine architecture values */
enum ElfMachine {
    EM_X86      = 3,
    EM_X86_64   = 62,
    EM_ARM      = 40,
    EM_AARCH64  = 183,
    EM_RISCV    = 243
};

/* Global flag for graceful shutdown */
static volatile sig_atomic_t server_running = 1;

/* Structure to hold parsed ELF file information */
typedef struct {
    bool         is_valid_elf;
    bool         is_64_bit;
    bool         is_little_endian;
    const char  *class_name;
    const char  *endianness;
    const char  *file_type;
    const char  *file_type_symbol;
    const char  *machine_arch;
    const char  *machine_symbol;
    uint64_t     entry_point;
    const char  *error_message;
} InspectionResult;

/* Function declarations */
static void run_server(const char *socket_path) __attribute__((noreturn));
static void handle_client(int client_socket);
static void handle_shutdown_signal(int sig);
static ssize_t read_exact(int socket_fd, unsigned char *buffer, size_t length);
static ssize_t write_all(int socket_fd, const unsigned char *buffer, size_t length);
static void inspect_elf_data(const unsigned char *data, size_t data_size, InspectionResult *result);
static void format_response(const InspectionResult *result, const char *filename, char *response_buffer, size_t buffer_size);
static bool validate_filename(const char *filename, size_t length);

/* Signal handler for graceful shutdown */
static void handle_shutdown_signal(int sig) {
    (void)sig;
    server_running = 0;
}

/* Validate filename contains no embedded null bytes */
static bool validate_filename(const char *filename, size_t length) {
    size_t i;
    for (i = 0; i < length; i++) {
        if (filename[i] == '\0') {
            return false;
        }
    }
    return true;
}

/* Swap bytes in a 16-bit value */
static uint16_t swap_uint16(const uint16_t value) {
    return (uint16_t)((value << BYTE_SHIFT_8) | (value >> BYTE_SHIFT_8));
}

/* Swap bytes in a 32-bit value */
static uint32_t swap_uint32(const uint32_t value) {
    return ((value << BYTE_SHIFT_24) & BYTE_MASK_HIGH) |
           ((value << BYTE_SHIFT_8)  & BYTE_MASK_3) |
           ((value >> BYTE_SHIFT_8)  & BYTE_MASK_2) |
           ((value >> BYTE_SHIFT_24) & BYTE_MASK_LOW);
}

/* Swap bytes in a 64-bit value */
static uint64_t swap_uint64(const uint64_t value) {
    return ((value << BYTE_SHIFT_56) & BYTE_MASK_HIGH_64) |
           ((value << BYTE_SHIFT_40) & BYTE_MASK_7_64) |
           ((value << BYTE_SHIFT_24) & BYTE_MASK_6_64) |
           ((value << BYTE_SHIFT_8)  & BYTE_MASK_5_64) |
           ((value >> BYTE_SHIFT_8)  & BYTE_MASK_4_64) |
           ((value >> BYTE_SHIFT_24) & BYTE_MASK_3_64) |
           ((value >> BYTE_SHIFT_40) & BYTE_MASK_2_64) |
           ((value >> BYTE_SHIFT_56) & BYTE_MASK_LOW_64);
}

/* Check if system uses little endian byte order */
static bool is_system_little_endian(void) {
    const uint16_t test = 1;
    return *((const uint8_t*)&test) == 1;
}

/* Determine if byte swapping is needed */
static bool needs_byte_swap(const bool file_is_little_endian) {
    return is_system_little_endian() != file_is_little_endian;
}

/* Read a 16-bit value from buffer with optional byte swapping */
static uint16_t read_uint16(const unsigned char *buffer, const bool swap) {
    uint16_t value;
    memcpy(&value, buffer, sizeof(value));
    return swap ? swap_uint16(value) : value;
}

/* Read a 32-bit value from buffer with optional byte swapping */
static uint32_t read_uint32(const unsigned char *buffer, const bool swap) {
    uint32_t value;
    memcpy(&value, buffer, sizeof(value));
    return swap ? swap_uint32(value) : value;
}

/* Read a 64-bit value from buffer with optional byte swapping */
static uint64_t read_uint64(const unsigned char *buffer, const bool swap) {
    uint64_t value;
    memcpy(&value, buffer, sizeof(value));
    return swap ? swap_uint64(value) : value;
}

/* Get human-readable name for ELF class */
static const char* get_class_name(const unsigned char elf_class) {
    switch (elf_class) {
        case ELF_CLASS_32:  return "ELF32";
        case ELF_CLASS_64:  return "ELF64";
        default:            return "Unknown";
    }
}

/* Get human-readable name for data encoding */
static const char* get_endianness_name(const unsigned char data_encoding) {
    switch (data_encoding) {
        case ELF_DATA_LITTLE:  return "Little Endian";
        case ELF_DATA_BIG:     return "Big Endian";
        default:               return "Unknown";
    }
}

/* Get human-readable name for file type */
static const char* get_file_type_name(const uint16_t e_type) {
    switch (e_type) {
        case ET_NONE:  return "No file type";
        case ET_REL:   return "Relocatable";
        case ET_EXEC:  return "Executable";
        case ET_DYN:   return "Shared object";
        case ET_CORE:  return "Core file";
        default:       return "Unknown";
    }
}

/* Get symbolic name for file type */
static const char* get_file_type_symbol(const uint16_t e_type) {
    switch (e_type) {
        case ET_NONE:  return "ET_NONE";
        case ET_REL:   return "ET_REL";
        case ET_EXEC:  return "ET_EXEC";
        case ET_DYN:   return "ET_DYN";
        case ET_CORE:  return "ET_CORE";
        default:       return "ET_UNKNOWN";
    }
}

/* Get human-readable name for machine architecture */
static const char* get_machine_name(const uint16_t e_machine) {
    switch (e_machine) {
        case EM_X86:      return "x86";
        case EM_X86_64:   return "x86-64";
        case EM_ARM:      return "ARM";
        case EM_AARCH64:  return "AArch64";
        case EM_RISCV:    return "RISC-V";
        default:          return "Unknown";
    }
}

/* Get symbolic name for machine architecture */
static const char* get_machine_symbol(const uint16_t e_machine) {
    switch (e_machine) {
        case EM_X86:      return "EM_X86";
        case EM_X86_64:   return "EM_X86_64";
        case EM_ARM:      return "EM_ARM";
        case EM_AARCH64:  return "EM_AARCH64";
        case EM_RISCV:    return "EM_RISCV";
        default:          return "EM_UNKNOWN";
    }
}

/* Validate ELF magic number */
static bool validate_magic_number(const unsigned char *header) {
    return header[EI_MAG0] == ELF_MAGIC_0 &&
           header[EI_MAG1] == ELF_MAGIC_1 &&
           header[EI_MAG2] == ELF_MAGIC_2 &&
           header[EI_MAG3] == ELF_MAGIC_3;
}

/* Validate ELF identification fields */
static bool validate_elf_ident(const unsigned char *header, InspectionResult *result) {
    unsigned char elf_class;
    unsigned char data_encoding;
    unsigned char elf_version;

    if (!validate_magic_number(header)) {
        result->error_message = "Magic number mismatch";
        return false;
    }

    elf_class = header[EI_CLASS];
    if (elf_class != ELF_CLASS_32 && elf_class != ELF_CLASS_64) {
        result->error_message = "Invalid ELF class";
        return false;
    }

    data_encoding = header[EI_DATA];
    if (data_encoding != ELF_DATA_LITTLE && data_encoding != ELF_DATA_BIG) {
        result->error_message = "Invalid data encoding";
        return false;
    }

    elf_version = header[EI_VERSION];
    if (elf_version != ELF_VERSION_CURRENT) {
        result->error_message = "Unsupported ELF version in e_ident";
        return false;
    }

    return true;
}

/* Extract basic information from ELF identification fields */
static void extract_elf_ident_info(const unsigned char *header, InspectionResult *result) {
    unsigned char elf_class;
    unsigned char data_encoding;

    elf_class     = header[EI_CLASS];
    data_encoding = header[EI_DATA];

    result->is_64_bit        = (elf_class == ELF_CLASS_64);
    result->is_little_endian = (data_encoding == ELF_DATA_LITTLE);
    result->class_name       = get_class_name(elf_class);
    result->endianness       = get_endianness_name(data_encoding);
}

/* Parse 64-bit ELF header fields */
static bool parse_elf64_header(const unsigned char *header, bool swap, InspectionResult *result) {
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;

    e_type    = read_uint16(header + EHDR_TYPE_OFFSET, swap);
    e_machine = read_uint16(header + EHDR_MACHINE_OFFSET, swap);
    e_version = read_uint32(header + EHDR_VERSION_OFFSET, swap);
    e_entry   = read_uint64(header + EHDR_ENTRY_OFFSET_64, swap);

    if (e_version != ELF_VERSION_CURRENT) {
        result->error_message = "Unsupported ELF version in e_version field";
        return false;
    }

    result->file_type        = get_file_type_name(e_type);
    result->file_type_symbol = get_file_type_symbol(e_type);
    result->machine_arch     = get_machine_name(e_machine);
    result->machine_symbol   = get_machine_symbol(e_machine);
    result->entry_point      = e_entry;

    return true;
}

/* Parse 32-bit ELF header fields */
static bool parse_elf32_header(const unsigned char *header, const bool swap, InspectionResult *result) {
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint32_t e_entry;

    e_type    = read_uint16(header + EHDR_TYPE_OFFSET, swap);
    e_machine = read_uint16(header + EHDR_MACHINE_OFFSET, swap);
    e_version = read_uint32(header + EHDR_VERSION_OFFSET, swap);
    e_entry   = read_uint32(header + EHDR_ENTRY_OFFSET_32, swap);

    if (e_version != ELF_VERSION_CURRENT) {
        result->error_message = "Unsupported ELF version in e_version field";
        return false;
    }

    result->file_type        = get_file_type_name(e_type);
    result->file_type_symbol = get_file_type_symbol(e_type);
    result->machine_arch     = get_machine_name(e_machine);
    result->machine_symbol   = get_machine_symbol(e_machine);
    result->entry_point      = e_entry;

    return true;
}

/* Inspect ELF data and populate result structure */
static void inspect_elf_data(const unsigned char *data, size_t data_size, InspectionResult *result) {
    bool swap;
    bool success;

    memset(result, 0, sizeof(*result));

    if (data_size < MIN_ELF_HEADER_SIZE) {
        result->error_message = "File too small for ELF header";
        return;
    }

    if (!validate_elf_ident(data, result)) {
        return;
    }

    result->is_valid_elf = true;
    extract_elf_ident_info(data, result);

    swap = needs_byte_swap(result->is_little_endian);

    if (result->is_64_bit) {
        success = parse_elf64_header(data, swap, result);
    } else {
        success = parse_elf32_header(data, swap, result);
    }

    if (!success) {
        result->is_valid_elf = false;
    }
}

/* Format inspection results into ASCII response string */
static void format_response(const InspectionResult *result, const char *filename, char *response_buffer, size_t buffer_size) {
    int written;
    int error_written;
    int info_written;
    size_t remaining;

    /* Ensure we have enough space for any error message */
    if (buffer_size < MIN_RESPONSE_SIZE) {
        return;
    }

    written = snprintf(response_buffer, buffer_size, "File: %s\n", filename);
    if (written < 0 || (size_t)written >= buffer_size) {
        snprintf(response_buffer, buffer_size, "Error: Filename too long\n");
        return;
    }

    remaining = buffer_size - (size_t)written;

    if (!result->is_valid_elf) {
        error_written = snprintf(response_buffer + written, remaining,
                 "Valid ELF: no\nError: %s\n", result->error_message);
        if (error_written < 0 || (size_t)error_written >= remaining) {
            snprintf(response_buffer, buffer_size, "Error: Response too long\n");
        }
        return;
    }

    info_written = snprintf(response_buffer + written, remaining,
             "Valid ELF: yes\n"
             "Class: %s\n"
             "Endianness: %s\n"
             "Type: %s (%s)\n"
             "Machine: %s (%s)\n"
             "Entry point: 0x%llx\n",
             result->class_name,
             result->endianness,
             result->file_type,
             result->file_type_symbol,
             result->machine_arch,
             result->machine_symbol,
             (unsigned long long)result->entry_point);

    if (info_written < 0 || (size_t)info_written >= remaining) {
        snprintf(response_buffer, buffer_size, "Error: Response too long\n");
    }
}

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

/* Handle a single client connection */
static void handle_client(int client_socket) {
    unsigned char request_header[REQUEST_HEADER_SIZE];
    uint32_t filename_length_net;
    uint32_t file_size_net;
    uint32_t filename_length;
    uint32_t file_size;
    char *filename;
    unsigned char *file_data;
    InspectionResult result;
    char response_buffer[MAX_RESPONSE_SIZE];
    uint32_t response_length;
    uint32_t response_length_net;
    unsigned char response_header[RESPONSE_HEADER_SIZE];
    ssize_t bytes_read;

    filename = NULL;
    file_data = NULL;

    bytes_read = read_exact(client_socket, request_header, REQUEST_HEADER_SIZE);
    if (bytes_read != REQUEST_HEADER_SIZE) {
        LOG_ERROR("Failed to read request header (got %zd bytes)", bytes_read);
        goto cleanup;
    }

    memcpy(&filename_length_net, request_header + FILENAME_HEADER_OFFSET, sizeof(filename_length_net));
    memcpy(&file_size_net, request_header + FILESIZE_HEADER_OFFSET, sizeof(file_size_net));

    filename_length = ntohl(filename_length_net);
    file_size = ntohl(file_size_net);

    if (filename_length == 0 || filename_length > MAX_FILENAME_LENGTH) {
        LOG_ERROR("Invalid filename length: %u", filename_length);
        goto cleanup;
    }

    if (file_size == 0 || file_size > MAX_FILE_SIZE) {
        LOG_ERROR("Invalid file size: %u", file_size);
        goto cleanup;
    }

    filename = malloc(filename_length + 1);
    if (filename == NULL) {
        LOG_ERROR("Failed to allocate %u bytes for filename", filename_length);
        goto cleanup;
    }

    bytes_read = read_exact(client_socket, (unsigned char *)filename, filename_length);
    if (bytes_read != (ssize_t)filename_length) {
        LOG_ERROR("Failed to read filename (expected %u, got %zd)", filename_length, bytes_read);
        goto cleanup;
    }
    filename[filename_length] = '\0';

    /* Validate filename has no embedded nulls */
    if (!validate_filename(filename, filename_length)) {
        LOG_ERROR("Filename contains embedded null bytes");
        goto cleanup;
    }

    file_data = malloc(file_size);
    if (file_data == NULL) {
        LOG_ERROR("Failed to allocate %u bytes for file data", file_size);
        goto cleanup;
    }

    bytes_read = read_exact(client_socket, file_data, file_size);
    if (bytes_read != (ssize_t)file_size) {
        LOG_ERROR("Failed to read file data (expected %u, got %zd)", file_size, bytes_read);
        goto cleanup;
    }

    LOG_INFO("Processing file '%s' (%u bytes)", filename, file_size);

    inspect_elf_data(file_data, file_size, &result);
    format_response(&result, filename, response_buffer, MAX_RESPONSE_SIZE);

    response_length = (uint32_t)strlen(response_buffer);
    response_length_net = htonl(response_length);
    memcpy(response_header, &response_length_net, sizeof(response_length_net));

    if (write_all(client_socket, response_header, sizeof(response_header)) < 0) {
        LOG_ERROR("Failed to write response header: %s", strerror(errno));
        goto cleanup;
    }

    if (write_all(client_socket, (unsigned char *)response_buffer, response_length) < 0) {
        LOG_ERROR("Failed to write response: %s", strerror(errno));
        goto cleanup;
    }

    shutdown(client_socket, SHUT_WR);

cleanup:
    free(filename);
    free(file_data);
}

/* Run the server loop */
static void run_server(const char *socket_path) {
    int server_socket;
    int client_socket;
    struct sockaddr_un server_addr;


    if (signal(SIGINT, handle_shutdown_signal) == SIG_ERR) {
        LOG_ERROR("Failed to set SIGINT handler: %s", strerror(errno));
        exit(EXIT_FAILURE_CODE);
    }

    if (signal(SIGTERM, handle_shutdown_signal) == SIG_ERR) {
        LOG_ERROR("Failed to set SIGTERM handler: %s", strerror(errno));
        exit(EXIT_FAILURE_CODE);
    }

    /* Ignore SIGPIPE */
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        LOG_ERROR("Failed to ignore SIGPIPE: %s", strerror(errno));
        exit(EXIT_FAILURE_CODE);
    }

    server_socket = socket(AF_UNIX, SOCK_STREAM, 0);
    if (server_socket < 0) {
        LOG_ERROR("Failed to create socket: %s", strerror(errno));
        exit(EXIT_FAILURE_CODE);
    }

    unlink(socket_path);

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sun_family = AF_UNIX;
    strncpy(server_addr.sun_path, socket_path, sizeof(server_addr.sun_path) - 1);

    if (bind(server_socket, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        LOG_ERROR("Failed to bind socket: %s", strerror(errno));
        close(server_socket);
        exit(EXIT_FAILURE_CODE);
    }

    if (chmod(socket_path, SOCKET_PERMISSIONS) < 0) {
        LOG_ERROR("Failed to set socket permissions: %s", strerror(errno));
        close(server_socket);
        unlink(socket_path);
        exit(EXIT_FAILURE_CODE);
    }

    if (listen(server_socket, LISTEN_BACKLOG) < 0) {
        LOG_ERROR("Failed to listen on socket: %s", strerror(errno));
        close(server_socket);
        unlink(socket_path);
        exit(EXIT_FAILURE_CODE);
    }

    LOG_INFO("Server listening on %s", socket_path);

    while (server_running) {
        client_socket = accept(server_socket, NULL, NULL);
        if (client_socket < 0) {
            if (errno == EINTR) {
                if (!server_running) {
                    break;
                }
                continue;
            }
            LOG_ERROR("Failed to accept connection: %s", strerror(errno));
            continue;
        }

        handle_client(client_socket);
        close(client_socket);
    }

    LOG_INFO("Server shutting down");
    close(server_socket);
    unlink(socket_path);
    exit(EXIT_SUCCESS_CODE);
}

/* Main entry point */
int main(const int argc, char *argv[]) {
    const char *socket_path;

    if (argc != REQUIRED_ARGC) {
        fprintf(stderr, "Usage: %s <socket_path>\n", argv[0]);
        return EXIT_FAILURE_CODE;
    }

    socket_path = argv[1];
    run_server(socket_path);
}
