# C port of the DV-QKD post-processing. Needs gcc (or clang) with __int128 and zlib.
#   make            -> build/qkd_alice, build/qkd_bob, build/qkd_test
#   make test       -> run unit tests
#   make CC=aarch64-linux-gnu-gcc   (cross-compile for Kria KV260; needs an aarch64 zlib in the sysroot)

CC      ?= gcc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=gnu11 -Wall -Wextra -D_FILE_OFFSET_BITS=64
LDLIBS  := -lz -lm

# native Windows (MinGW) needs Winsock + BCrypt; Cygwin and Linux use the POSIX code path
TARGET  := $(shell $(CC) -dumpmachine)
ifeq ($(OS),Windows_NT)
EXE     := .exe
endif
ifneq (,$(findstring mingw,$(TARGET)))
LDLIBS  += -lws2_32 -lbcrypt
CFLAGS  += -D_WIN32_WINNT=0x0A00 -D__USE_MINGW_ANSI_STDIO=1
endif

LIB  := src/util.c src/json.c src/crypto.c src/perm.c src/cascade.c src/estimation.c src/channel.c src/protocol.c
HDR  := $(wildcard src/*.h)
BINS := build/qkd_alice$(EXE) build/qkd_bob$(EXE) build/qkd_test$(EXE)

all: $(BINS)

build/qkd_alice$(EXE): src/alice.c $(LIB) $(HDR) | build
	$(CC) $(CFLAGS) -o $@ src/alice.c $(LIB) $(LDLIBS)

build/qkd_bob$(EXE): src/bob.c $(LIB) $(HDR) | build
	$(CC) $(CFLAGS) -o $@ src/bob.c $(LIB) $(LDLIBS)

build/qkd_test$(EXE): src/test.c $(LIB) $(HDR) | build
	$(CC) $(CFLAGS) -o $@ src/test.c $(LIB) $(LDLIBS)

build:
	mkdir -p build

test: build/qkd_test$(EXE)
	./build/qkd_test$(EXE)

clean:
	-rm -f $(BINS)

.PHONY: all test clean
