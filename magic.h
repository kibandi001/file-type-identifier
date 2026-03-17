#ifndef MAGIC_H
#define MAGIC_H

#include <stdint.h>
#include <stddef.h>

#define MAX_MAGIC_BYTES 16
#define MAX_SIGNATURES  64

typedef struct {
    const char *name;         /* Human-readable file type name */
    const char *mime_type;    /* MIME type string              */
    const char *extension;    /* Common file extension         */
    const char *category;     /* Category (image, audio, etc.) */
    uint8_t     magic[MAX_MAGIC_BYTES]; /* Magic byte pattern   */
    size_t      magic_len;    /* Number of bytes to match      */
    size_t      offset;       /* Byte offset in file to check  */
} FileSignature;

typedef struct {
    const char *name;
    const char *mime_type;
    const char *extension;
    const char *category;
    uint8_t     header[MAX_MAGIC_BYTES];
    size_t      header_len;
    int         confidence;   /* 0-100 */
} FileInfo;

FileInfo identify_file(const char *filepath);
void     print_hex_dump(const uint8_t *data, size_t len, size_t offset);
void     print_file_info(const FileInfo *info, const char *filepath);

#endif /* MAGIC_H */
