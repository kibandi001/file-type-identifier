CC      = gcc
CFLAGS  = -Wall -Wextra -Wpedantic -std=c11 -O2
TARGET  = magic_id
SRCS    = main.c magic.c
OBJS    = $(SRCS:.c=.o)

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c magic.h
	$(CC) $(CFLAGS) -c -o $@ $<

test: $(TARGET)
	@echo "=== Generating binary test files ==="
	@python3 -c "\
import sys; \
files = { \
  'test_fake.jpg':    bytes([0xFF,0xD8,0xFF,0xE0]) + b'fake jpeg', \
  'test_fake.png':    bytes([0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A]) + b'fake png', \
  'test_fake.docx':   bytes([0x50,0x4B,0x03,0x04]) + b'fake docx', \
  'test_fake.pdf':    b'%PDF-1.4 fake pdf', \
  'test_fake.gz':     bytes([0x1F,0x8B]) + b'fake gzip', \
  'test_fake.elf':    bytes([0x7F,0x45,0x4C,0x46]) + b'fake elf', \
  'test_fake.flac':   bytes([0x66,0x4C,0x61,0x43]) + b'fake flac', \
  'test_fake.sqlite': b'SQLite format 3\x00' + b'fake sqlite', \
  'test_unknown.bin': b'RANDOM BYTES NO SIGNATURE', \
}; \
[open(k,'wb').write(v) for k,v in files.items()]; \
print('Files generated.')"
	@echo ""
	@echo "=== Running magic_id ==="
	./$(TARGET) test_fake.jpg test_fake.png test_fake.docx \
	            test_fake.pdf test_fake.gz test_fake.elf \
	            test_fake.flac test_fake.sqlite test_unknown.bin
	@echo "=== Cleanup ==="
	@rm -f test_fake.* test_unknown.bin

clean:
	rm -f $(OBJS) $(TARGET)
