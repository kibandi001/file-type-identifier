# File Type Identifier Using Magic Numbers

A command-line tool written in C that identifies file types by inspecting raw binary signatures — commonly known as **magic numbers** — embedded in file headers. File extensions are ignored entirely; the tool reads what the file actually *is* at the byte level.

---

## How It Works

Every well-defined file format reserves the first few bytes of its binary content for a fixed signature. A PNG file always begins with `89 50 4E 47 0D 0A 1A 0A`. A PDF always starts with `%PDF`. An ELF executable opens with `7F 45 4C 46`. These patterns exist independent of whatever extension the OS shows you.

This tool reads up to 512 bytes from the start of a file, then walks a table of 50 known signatures — checking the right byte offset for each — until it finds a match. It then reports the file's type, MIME type, category, and expected extension, alongside a formatted hex+ASCII dump of the raw header.

```txt
  ███╗   ███╗ █████╗  ██████╗ ██╗ ██████╗
  ████╗ ████║██╔══██╗██╔════╝ ██║██╔════╝
  ██╔████╔██║███████║██║  ███╗██║██║
  ██║╚██╔╝██║██╔══██║██║   ██║██║██║
  ██║ ╚═╝ ██║██║  ██║╚██████╔╝██║╚██████╗
  ╚═╝     ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝ ╚═════╝
      Magic-Number File Type Identifier
      Inspects raw binary headers — ignores extensions
```

---

## Features

- **Extension-agnostic** — a JPEG renamed to `.txt` is still identified as a JPEG
- **50 file format signatures** across 7 categories
- **Offset-aware matching** — handles formats like WebP whose magic bytes don't start at byte 0
- **Hex + ASCII header dump** — shows the raw bytes that triggered the match
- **Batch mode** — analyse multiple files in one invocation with a summary at the end
- **Confidence scoring** — reports match certainty (HIGH / MEDIUM / LOW)
- **ANSI colour output** — categories, results, and confidence levels are colour-coded in supported terminals
- Zero dependencies — pure C11, standard library only

---

## Supported File Formats

| Category   | Formats |
| --- | --- |
| Image      | JPEG, PNG, GIF (87a/89a), BMP, TIFF (LE/BE), WebP, ICO |
| Audio      | MP3 (ID3 / sync), FLAC, WAV, OGG, MIDI, AAC |
| Video      | MP4, AVI, MKV/WebM, MOV, FLV |
| Document   | PDF, DOCX/XLSX/PPTX (ZIP-based), DOC (OLE2), RTF, PostScript |
| Archive    | ZIP, RAR (v4/v5), 7-Zip, Gzip, Bzip2, XZ, TAR, ZSTD |
| Executable | ELF, PE/EXE/DLL (Windows), Mach-O 32-bit, Mach-O 64-bit, Java Class, Python Bytecode, WebAssembly |
| Database   | SQLite |
| Font       | TrueType (TTF), OpenType (OTF), WOFF, WOFF2 |

---

## Project Structure

```a
file_identifier/
├── magic.h      # Structs (FileSignature, FileInfo) and function prototypes
├── magic.c      # Signature table, identify_file(), hex dump printer
├── main.c       # CLI entry point — argument parsing, output formatting
└── Makefile     # Build and test automation
```

### `magic.h`

Defines the two core data structures:

- `FileSignature` — an entry in the lookup table: name, MIME type, extension, category, the magic byte pattern, its length, and the byte offset to check it at
- `FileInfo` — the result returned after analysing a file: matched type info plus the raw header bytes captured during the read

### `magic.c`

Contains the full 50-entry signature table as a static array of `FileSignature` structs, and implements three functions:

- `identify_file(path)` — opens the file, reads the header, walks the table, returns a `FileInfo`
- `print_hex_dump(data, len, offset)` — renders a formatted 16-bytes-per-row hex + ASCII view
- `print_file_info(info, path)` — structured result display

### `main.c`

Handles the command-line interface: argument validation, per-file analysis loop, ANSI-coloured output, and a multi-file summary when more than one path is given.

---

## Building

**Requirements:** GCC (or any C11-compatible compiler), Make, a POSIX-compatible shell.

```bash
# Compile
make

# This produces the ./magic_id binary
```

To compile manually without Make:

```bash
gcc -Wall -Wextra -std=c11 -O2 -o magic_id main.c magic.c
```

---

## Usage

```bash
# Single file
./magic_id /path/to/file

# Multiple files
./magic_id file1 file2 file3

# Works correctly regardless of extension
./magic_id suspicious.txt mystery.bin renamed_image.pdf
```

### Example Output

```text
━━━  Analysing: archive.bin  ━━━

  [✔] Gzip Archive
      Category  : Archive
      MIME      : application/gzip
      Extension : .gz
      Confidence: HIGH (95%)

  ── Header bytes ──────────────────────────────
  0000  1F 8B 08 00 00 00 00 00  00 03 CB 48 CD C9 C9 57  |...........H...W|
```

---

## Running the Tests

The Makefile includes a `test` target that generates nine synthetic binary files with correct magic byte headers, runs the identifier over all of them, then cleans up:

```bash
make test
```

Expected results: 8 files correctly identified (JPEG, PNG, DOCX, PDF, Gzip, ELF, FLAC, SQLite), 1 correctly flagged as unknown.

---

## Extending the Signature Table

All signatures live in the `SIGNATURES[]` array in `magic.c`. Each entry follows this pattern:

```c
{
    "Display Name",       /* name       */
    "type/subtype",       /* mime_type  */
    ".ext",               /* extension  */
    "Category",           /* category   */
    {0xXX, 0xXX, ...},    /* magic bytes */
    N,                    /* magic_len  — number of bytes to match */
    OFFSET                /* byte offset in file where match begins */
},
```

Add a new entry to the array, recompile, and it is immediately active. No other changes are required.

---

## Limitations

- **Ambiguous formats** — ZIP, DOCX, XLSX, and PPTX share the same `PK\x03\x04` magic signature. The tool reports the ZIP family; distinguishing between Office formats would require inspecting the ZIP's internal directory, which is out of scope for a header-only inspector.
- **Text-based formats** — plain text, CSV, JSON, XML, HTML, and source code files have no magic bytes. These formats are identified only by convention (extension or encoding hints), so they are not currently detected.
- **Confidence ceiling** — all magic-byte matches report 95% rather than 100% because a file could be deliberately crafted to have a valid header but invalid body. True validation requires full format parsing.
- **Large offsets** — signatures at offsets beyond 512 bytes are not supported by the current fixed-size read buffer.

---

## Implementation Notes

- The header read is capped at 512 bytes. This is sufficient for all supported signatures, the farthest of which (TAR's `ustar` marker) sits at byte offset 257.
- `memcmp` is used for all matching — no byte-by-byte loops, no string functions. This keeps matching branchless and fast.
- The tool makes a single `fread` call per file and immediately closes the file descriptor. It never writes to or modifies any analysed file.
- All output goes to `stdout`; errors (e.g. file not found) go to `stderr`.

---

## TO-DO

- [ ] Disambiguate ZIP-based formats
- [ ] calculate Shannon entropy of the header; very high entropy suggests encrypted or already-compressed data even when no signature matches
- [ ] supporting YARA rule files as a signature source *{ambitious}*
- [ ] Scan the full file body for signatures, not just the header, to find files hidden or concatenated inside other files
- [ ] file command compatibility mode

## License

MIT — free to use, modify, and distribute.
