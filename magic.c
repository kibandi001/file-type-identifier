/*
 * magic.c — File Type Identifier via Magic Number Inspection
 *
 * Reads the raw binary header of a file and compares it against a
 * table of known magic-byte signatures to determine the actual file
 * format, independent of the file's extension.
 */

#include "magic.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

/* ------------------------------------------------------------------ *
 *  Signature table                                                     *
 *  Each entry specifies: name, MIME, extension, category,             *
 *  magic bytes, length of magic, and byte offset in the file.         *
 * ------------------------------------------------------------------ */
static const FileSignature SIGNATURES[] = {

    /* ── Images ─────────────────────────────────────────────────── */
    {
        "JPEG Image", "image/jpeg", ".jpg", "Image",
        {0xFF, 0xD8, 0xFF}, 3, 0
    },
    {
        "PNG Image", "image/png", ".png", "Image",
        {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, 8, 0
    },
    {
        "GIF Image (87a)", "image/gif", ".gif", "Image",
        {0x47, 0x49, 0x46, 0x38, 0x37, 0x61}, 6, 0
    },
    {
        "GIF Image (89a)", "image/gif", ".gif", "Image",
        {0x47, 0x49, 0x46, 0x38, 0x39, 0x61}, 6, 0
    },
    {
        "BMP Image", "image/bmp", ".bmp", "Image",
        {0x42, 0x4D}, 2, 0
    },
    {
        "TIFF Image (LE)", "image/tiff", ".tiff", "Image",
        {0x49, 0x49, 0x2A, 0x00}, 4, 0
    },
    {
        "TIFF Image (BE)", "image/tiff", ".tiff", "Image",
        {0x4D, 0x4D, 0x00, 0x2A}, 4, 0
    },
    {
        "WebP Image", "image/webp", ".webp", "Image",
        {0x57, 0x45, 0x42, 0x50}, 4, 8       /* offset 8 inside RIFF */
    },
    {
        "ICO Icon", "image/x-icon", ".ico", "Image",
        {0x00, 0x00, 0x01, 0x00}, 4, 0
    },

    /* ── Audio ───────────────────────────────────────────────────── */
    {
        "MP3 Audio (ID3)", "audio/mpeg", ".mp3", "Audio",
        {0x49, 0x44, 0x33}, 3, 0
    },
    {
        "MP3 Audio (sync)", "audio/mpeg", ".mp3", "Audio",
        {0xFF, 0xFB}, 2, 0
    },
    {
        "FLAC Audio", "audio/flac", ".flac", "Audio",
        {0x66, 0x4C, 0x61, 0x43}, 4, 0
    },
    {
        "WAV Audio", "audio/wav", ".wav", "Audio",
        {0x52, 0x49, 0x46, 0x46}, 4, 0       /* RIFF header */
    },
    {
        "OGG Audio", "audio/ogg", ".ogg", "Audio",
        {0x4F, 0x67, 0x67, 0x53}, 4, 0
    },
    {
        "MIDI Audio", "audio/midi", ".mid", "Audio",
        {0x4D, 0x54, 0x68, 0x64}, 4, 0
    },
    {
        "AAC Audio", "audio/aac", ".aac", "Audio",
        {0xFF, 0xF1}, 2, 0
    },

    /* ── Video ───────────────────────────────────────────────────── */
    {
        "MP4 Video", "video/mp4", ".mp4", "Video",
        {0x66, 0x74, 0x79, 0x70}, 4, 4       /* 'ftyp' at offset 4 */
    },
    {
        "AVI Video", "video/x-msvideo", ".avi", "Video",
        {0x52, 0x49, 0x46, 0x46}, 4, 0       /* also RIFF */
    },
    {
        "MKV/WebM Video", "video/webm", ".mkv", "Video",
        {0x1A, 0x45, 0xDF, 0xA3}, 4, 0
    },
    {
        "MOV Video", "video/quicktime", ".mov", "Video",
        {0x66, 0x74, 0x79, 0x70, 0x71, 0x74}, 6, 4
    },
    {
        "FLV Video", "video/x-flv", ".flv", "Video",
        {0x46, 0x4C, 0x56, 0x01}, 4, 0
    },

    /* ── Documents ───────────────────────────────────────────────── */
    {
        "PDF Document", "application/pdf", ".pdf", "Document",
        {0x25, 0x50, 0x44, 0x46, 0x2D}, 5, 0
    },
    {
        "MS Office / ZIP-based (DOCX/XLSX/PPTX)", "application/zip",
        ".docx/.xlsx/.pptx", "Document",
        {0x50, 0x4B, 0x03, 0x04}, 4, 0
    },
    {
        "MS Word 97-2003 (DOC)", "application/msword", ".doc", "Document",
        {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, 8, 0
    },
    {
        "RTF Document", "application/rtf", ".rtf", "Document",
        {0x7B, 0x5C, 0x72, 0x74, 0x66, 0x31}, 6, 0
    },
    {
        "PostScript", "application/postscript", ".ps", "Document",
        {0x25, 0x21, 0x50, 0x53}, 4, 0
    },

    /* ── Archives ────────────────────────────────────────────────── */
    {
        "ZIP Archive", "application/zip", ".zip", "Archive",
        {0x50, 0x4B, 0x03, 0x04}, 4, 0
    },
    {
        "RAR Archive (v4)", "application/x-rar", ".rar", "Archive",
        {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00}, 7, 0
    },
    {
        "RAR Archive (v5)", "application/x-rar", ".rar", "Archive",
        {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00}, 8, 0
    },
    {
        "7-Zip Archive", "application/x-7z-compressed", ".7z", "Archive",
        {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, 6, 0
    },
    {
        "Gzip Archive", "application/gzip", ".gz", "Archive",
        {0x1F, 0x8B}, 2, 0
    },
    {
        "Bzip2 Archive", "application/x-bzip2", ".bz2", "Archive",
        {0x42, 0x5A, 0x68}, 3, 0
    },
    {
        "XZ Archive", "application/x-xz", ".xz", "Archive",
        {0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}, 6, 0
    },
    {
        "TAR Archive", "application/x-tar", ".tar",  "Archive",
        {0x75, 0x73, 0x74, 0x61, 0x72}, 5, 257   /* 'ustar' at 257 */
    },
    {
        "ZSTD Archive", "application/zstd", ".zst", "Archive",
        {0x28, 0xB5, 0x2F, 0xFD}, 4, 0
    },

    /* ── Executables & Binary ────────────────────────────────────── */
    {
        "ELF Executable (Linux/Unix)", "application/x-elf", ".elf",
        "Executable",
        {0x7F, 0x45, 0x4C, 0x46}, 4, 0
    },
    {
        "PE Executable (Windows EXE/DLL)", "application/x-msdownload",
        ".exe/.dll", "Executable",
        {0x4D, 0x5A}, 2, 0
    },
    {
        "Mach-O Binary (macOS 32-bit)", "application/x-mach-binary",
        ".dylib", "Executable",
        {0xCE, 0xFA, 0xED, 0xFE}, 4, 0
    },
    {
        "Mach-O Binary (macOS 64-bit)", "application/x-mach-binary",
        ".dylib", "Executable",
        {0xCF, 0xFA, 0xED, 0xFE}, 4, 0
    },
    {
        "Java Class File", "application/java-vm", ".class", "Executable",
        {0xCA, 0xFE, 0xBA, 0xBE}, 4, 0
    },
    {
        "Python Bytecode", "application/x-python-code", ".pyc",
        "Executable",
        {0x0D, 0x0D, 0x0A, 0x0A}, 4, 0
    },
    {
        "WebAssembly Binary", "application/wasm", ".wasm", "Executable",
        {0x00, 0x61, 0x73, 0x6D}, 4, 0
    },

    /* ── Databases & Data ────────────────────────────────────────── */
    {
        "SQLite Database", "application/x-sqlite3", ".sqlite", "Database",
        {0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66,
         0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00}, 16, 0
    },

    /* ── Fonts ───────────────────────────────────────────────────── */
    {
        "TrueType Font", "font/ttf", ".ttf", "Font",
        {0x00, 0x01, 0x00, 0x00, 0x00}, 5, 0
    },
    {
        "OpenType Font", "font/otf", ".otf", "Font",
        {0x4F, 0x54, 0x54, 0x4F}, 4, 0
    },
    {
        "WOFF Font", "font/woff", ".woff", "Font",
        {0x77, 0x4F, 0x46, 0x46}, 4, 0
    },
    {
        "WOFF2 Font", "font/woff2", ".woff2", "Font",
        {0x77, 0x4F, 0x46, 0x32}, 4, 0
    },
};

#define NUM_SIGNATURES (sizeof(SIGNATURES) / sizeof(SIGNATURES[0]))

/* ------------------------------------------------------------------ *
 *  identify_file                                                       *
 *  Opens the file, reads up to 512 bytes, then walks the signature    *
 *  table looking for a match.  Returns a populated FileInfo struct.   *
 * ------------------------------------------------------------------ */
FileInfo identify_file(const char *filepath)
{
    FileInfo result = {
        .name       = "Unknown",
        .mime_type  = "application/octet-stream",
        .extension  = "???",
        .category   = "Unknown",
        .header_len = 0,
        .confidence = 0
    };

    FILE *fp = fopen(filepath, "rb");
    if (!fp) {
        perror("fopen");
        return result;
    }

    /* Read a generous header — large enough for any offset we care about */
    uint8_t buf[512];
    size_t  nread = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);

    /* Store the raw header bytes for display */
    size_t store = nread < MAX_MAGIC_BYTES ? nread : MAX_MAGIC_BYTES;
    memcpy(result.header, buf, store);
    result.header_len = store;

    /* Walk the signature table */
    for (size_t i = 0; i < NUM_SIGNATURES; i++) {
        const FileSignature *sig = &SIGNATURES[i];
        size_t end = sig->offset + sig->magic_len;

        if (end > nread)
            continue;   /* file too small to contain this signature */

        if (memcmp(buf + sig->offset, sig->magic, sig->magic_len) == 0) {
            result.name       = sig->name;
            result.mime_type  = sig->mime_type;
            result.extension  = sig->extension;
            result.category   = sig->category;
            result.confidence = 95;
            break;
        }
    }

    return result;
}

/* ------------------------------------------------------------------ *
 *  print_hex_dump                                                      *
 *  Prints a formatted hex + ASCII dump of `len` bytes from `data`,    *
 *  showing the file offset on the left.                               *
 * ------------------------------------------------------------------ */
void print_hex_dump(const uint8_t *data, size_t len, size_t base_offset)
{
    const size_t ROW = 16;
    for (size_t i = 0; i < len; i += ROW) {
        /* Offset */
        printf("  %04zX  ", base_offset + i);

        /* Hex bytes */
        for (size_t j = 0; j < ROW; j++) {
            if (i + j < len)
                printf("%02X ", data[i + j]);
            else
                printf("   ");
            if (j == 7) printf(" ");
        }

        /* ASCII column */
        printf(" |");
        for (size_t j = 0; j < ROW && i + j < len; j++) {
            uint8_t c = data[i + j];
            printf("%c", (c >= 0x20 && c < 0x7F) ? c : '.');
        }
        printf("|\n");
    }
}

/* ------------------------------------------------------------------ *
 *  print_file_info                                                     *
 * ------------------------------------------------------------------ */
void print_file_info(const FileInfo *info, const char *filepath)
{
    printf("\n");
    printf("  ╔══════════════════════════════════════════════════╗\n");
    printf("  ║            FILE TYPE ANALYSIS RESULT            ║\n");
    printf("  ╚══════════════════════════════════════════════════╝\n\n");

    printf("  File       : %s\n",  filepath);
    printf("  Type       : %s\n",  info->name);
    printf("  Category   : %s\n",  info->category);
    printf("  MIME Type  : %s\n",  info->mime_type);
    printf("  Extension  : %s\n",  info->extension);
    printf("  Confidence : %d%%\n", info->confidence);

    printf("\n  ─── Raw Header (hex dump) ───\n");
    print_hex_dump(info->header, info->header_len, 0);
    printf("\n");
}
