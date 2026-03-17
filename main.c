/*
 * main.c — CLI entry point for the magic-number file type identifier.
 *
 * Usage:
 *   ./magic_id <file1> [file2 ...]
 *
 * The program reads each file's raw binary header, inspects it against
 * a table of known magic-byte signatures, and prints the identified
 * file type along with a hex dump of the first 16 header bytes.
 */

#include "magic.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Palette for ANSI terminal output */
#define CLR_RESET  "\033[0m"
#define CLR_BOLD   "\033[1m"
#define CLR_GREEN  "\033[32m"
#define CLR_YELLOW "\033[33m"
#define CLR_CYAN   "\033[36m"
#define CLR_RED    "\033[31m"
#define CLR_GRAY   "\033[90m"

/* ------------------------------------------------------------------ */

static void print_banner(void)
{
    printf(CLR_BOLD CLR_CYAN);
    printf("\n");
    printf("  ███╗   ███╗ █████╗  ██████╗ ██╗ ██████╗\n");
    printf("  ████╗ ████║██╔══██╗██╔════╝ ██║██╔════╝\n");
    printf("  ██╔████╔██║███████║██║  ███╗██║██║     \n");
    printf("  ██║╚██╔╝██║██╔══██║██║   ██║██║██║     \n");
    printf("  ██║ ╚═╝ ██║██║  ██║╚██████╔╝██║╚██████╗\n");
    printf("  ╚═╝     ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝ ╚═════╝\n");
    printf(CLR_RESET);
    printf(CLR_GRAY "      Magic-Number File Type Identifier\n" CLR_RESET);
    printf(CLR_GRAY "      Inspects raw binary headers — ignores extensions\n\n"
           CLR_RESET);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s <file> [file2 ...]\n\n"
            "  Identifies file types by inspecting binary magic numbers.\n"
            "  File extensions are ignored entirely.\n\n"
            "Examples:\n"
            "  %s image.png\n"
            "  %s mystery.bin document.pdf archive.zip\n\n",
            prog, prog, prog);
}

static const char *confidence_label(int c)
{
    if (c >= 90) return CLR_GREEN  "HIGH"   CLR_RESET;
    if (c >= 60) return CLR_YELLOW "MEDIUM" CLR_RESET;
    return               CLR_RED   "LOW"    CLR_RESET;
}

/* ------------------------------------------------------------------ */

int main(int argc, char *argv[])
{
    print_banner();

    if (argc < 2) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    int identified = 0, unknown = 0;

    for (int i = 1; i < argc; i++) {
        const char *path = argv[i];

        printf(CLR_BOLD "━━━  Analysing: %s  ━━━" CLR_RESET "\n", path);

        FileInfo info = identify_file(path);

        /* Pretty status line */
        if (info.confidence > 0) {
            printf("\n  " CLR_BOLD "[✔] %s" CLR_RESET "\n", info.name);
            printf("      Category  : " CLR_CYAN "%s" CLR_RESET "\n",
                   info.category);
            printf("      MIME      : %s\n", info.mime_type);
            printf("      Extension : %s\n", info.extension);
            printf("      Confidence: %s (%d%%)\n\n",
                   confidence_label(info.confidence), info.confidence);
            identified++;
        } else {
            printf("\n  " CLR_RED "[?] Unknown file type" CLR_RESET
                   " — no matching magic signature found.\n\n");
            unknown++;
        }

        /* Always show the raw header */
        printf("  " CLR_GRAY "── Header bytes ──────────────────────────────"
               CLR_RESET "\n");
        print_hex_dump(info.header, info.header_len, 0);
        printf("\n");
    }

    /* Summary when multiple files are given */
    if (argc > 2) {
        printf(CLR_BOLD "━━━  Summary  ━━━" CLR_RESET "\n");
        printf("  Files analysed  : %d\n", argc - 1);
        printf("  Identified      : " CLR_GREEN "%d" CLR_RESET "\n",
               identified);
        printf("  Unknown         : %s%d" CLR_RESET "\n",
               unknown ? CLR_RED : "", unknown);
        printf("\n");
    }

    return (unknown == argc - 1) ? EXIT_FAILURE : EXIT_SUCCESS;
}
