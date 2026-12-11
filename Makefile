CC      ?= gcc
CFLAGS  ?= -O3 -march=native -Wall -Wextra -std=c11
LDFLAGS ?= -lcrypto -lm

V4_BIN  := src/v4_c/bench_v4
V3_BIN  := src/v3_c/bench_c

.PHONY: all test bench checksums verify-checksums clean

all: $(V4_BIN) $(V3_BIN)

$(V4_BIN): src/v4_c/twist_v4.c src/v4_c/bench_v4.c src/v4_c/twist_v4.h
	$(CC) $(CFLAGS) src/v4_c/twist_v4.c src/v4_c/bench_v4.c -o $(V4_BIN) $(LDFLAGS)

$(V3_BIN): src/v3_c/twist_v3.c src/v3_c/bench_c.c src/v3_c/twist_v3.h
	$(CC) $(CFLAGS) src/v3_c/twist_v3.c src/v3_c/bench_c.c -o $(V3_BIN) $(LDFLAGS)

test: $(V4_BIN)
	python3 tests/verify_all.py

bench: $(V4_BIN)
	./$(V4_BIN)

checksums:
	find src tests attacks benchmarks docs README.md LICENSE SECURITY.md CONTRIBUTING.md CITATION.cff Makefile requirements.txt -type f ! -name 'bench_v4' ! -name 'bench_c' ! -name '*.pyc' | sort | xargs sha256sum > SHA256SUMS.txt

verify-checksums:
	sha256sum -c SHA256SUMS.txt

clean:
	rm -f $(V4_BIN) $(V3_BIN)
	find . -name '__pycache__' -type d -exec rm -rf {} +
