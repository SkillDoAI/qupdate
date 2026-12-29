# The build is CMake's; these are short names for it. BUILD=folder, OPTIONS="-DQU_CRYPTO=openssl ..."
BUILD ?= build
OPTIONS ?=
JOBS ?= 4
SECONDS ?= 60
COVERAGE ?= 80 70
TESTS ?=
CMAKE ?= cmake

.PHONY: all test sanitize threads hostile coverage policy fuzz docs dist bump format format-check install clean help

all: ## the library, qupdate and qupdate-fetch
	$(CMAKE) -S . -B $(BUILD) -DQU_BUILD_FETCH=ON $(OPTIONS)
	$(CMAKE) --build $(BUILD) -j$(JOBS)

test: all ## all tests
	cd $(BUILD) && ctest --no-tests=error -j$(JOBS) --output-on-failure $(TESTS)

sanitize: ## all tests under the address and undefined-behaviour checkers
	$(MAKE) test BUILD=$(BUILD)-sanitize OPTIONS='$(OPTIONS) -DCMAKE_BUILD_TYPE=Debug \
	    -DCMAKE_C_FLAGS="-O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined"'

threads: ## what may run in several threads at once, under the thread checker
	$(CMAKE) -S . -B $(BUILD)-threads $(OPTIONS) -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_FLAGS="-O1 -fsanitize=thread"
	$(CMAKE) --build $(BUILD)-threads -j$(JOBS) --target threads
	for t in $(BUILD)-threads/tests/test_threads_*; do [ ! -f $$t ] || { echo $$t && $$t || exit 1; }; done

hostile: ## the downloader against hostile servers: Linux, as root in a container with --cap-add SYS_ADMIN --cap-add NET_ADMIN --device /dev/net/tun
	$(CMAKE) -S . -B $(BUILD)-hostile -DQU_BUILD_FETCH=ON -DQU_FETCH_NO_CERTIFICATE_CHECK=ON \
	    -DCMAKE_EXE_LINKER_FLAGS=-static $(OPTIONS)
	$(CMAKE) --build $(BUILD)-hostile -j$(JOBS) --target qupdate-fetch qupdate-fetch-test
	python3 tests/fetch_test.py $(BUILD)-hostile/tests/qupdate-fetch-test $(BUILD)-hostile/qupdate-fetch

# %c: counts while it runs, for the programs that are killed
COUNT = -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_FLAGS="-O1 -fcoverage-mapping \
    -fprofile-instr-generate=$(abspath $(1))/runs/%p-%m%c.profraw \
    $(if $(filter Linux,$(shell uname)),-mllvm -runtime-counter-relocation)"
coverage: ## the lines that no test runs; COVERAGE: percent of lines and branches there must be. CC=clang. HOSTILE=1: with "hostile"
	mkdir -p $(BUILD)-coverage $(BUILD)-coverage-hostile
	touch $(BUILD)-coverage/begin $(BUILD)-coverage-hostile/begin
	$(MAKE) test BUILD=$(BUILD)-coverage TESTS="-E 'embed|verify|large'" \
	    OPTIONS='$(OPTIONS) $(call COUNT,$(BUILD)-coverage)'
	$(if $(HOSTILE),FETCH_SAN=1 $(MAKE) hostile BUILD=$(BUILD)-coverage \
	    OPTIONS='$(OPTIONS) $(call COUNT,$(BUILD)-coverage-hostile)')
	python3 tests/coverage.py $(COVERAGE) $(BUILD)-coverage $(if $(HOSTILE),$(BUILD)-coverage-hostile)

policy: all ## is the library, as installed, as strict as it should be?
	DESTDIR=$(abspath $(BUILD))/installed $(CMAKE) --install $(BUILD) --prefix /usr >/dev/null
	sh tests/policy.sh $(BUILD)/installed/usr $(BUILD) "$${CC:-cc}"

fuzz: ## guided fuzzing for SECONDS (60) with JOBS (4); needs CC=clang with libFuzzer
	$(CMAKE) -S . -B $(BUILD)-fuzz -DQU_BUILD_FUZZ=ON -DQU_BUILD_FETCH=ON $(OPTIONS)
	$(CMAKE) --build $(BUILD)-fuzz -j$(JOBS) --target guided qupdate-tool
	cd $(BUILD)-fuzz && sh "$(CURDIR)/tests/guided.sh" $$PWD/qupdate $$PWD/tests/guided $(SECONDS) $(JOBS)

docs: ## the public interface as HTML, from the headers in include/; needs doxygen
	mkdir -p "$(BUILD)"
	(cat Doxyfile; echo 'OUTPUT_DIRECTORY = "$(BUILD)/docs"'; \
	    sed -n 's/^#define QU_VERSION \(".*"\).*/PROJECT_NUMBER = \1/p' include/qupdate.h) | doxygen -
	@grep -nE "\]\([^)]*\)" "$(BUILD)"/docs/html/*.html; [ $$? = 1 ] # 0: a link it left as it was; 2: no pages
	@echo "$(BUILD)/docs/html/index.html"

V = $(shell sed -n 's/^.define QU_VERSION "\(.*\)".*/\1/p' include/qupdate.h)
dist: ## the archive of a release, from what is committed; the same bytes each time
	mkdir -p "$(BUILD)"
	git archive --format=tar.gz --prefix=qupdate-$V/ -o "$(BUILD)/qupdate-$V.tar.gz" HEAD
	cd "$(BUILD)" && openssl dgst -sha256 -r qupdate-$V.tar.gz

bump: ## the next version, as the commits since the last release ask for; then a pull request with it
	python3 .github/release.py bump

C_FILES = $(shell git ls-files -co --exclude-standard '*.c' '*.h')
PY_FILES = $(shell git ls-files -co --exclude-standard '*.py')
SH_FILES = $(shell git ls-files -co --exclude-standard '*.sh')
format: ## all code, in place: clang-format 23, ruff 0.15, shfmt 3.13
	clang-format -i $(C_FILES)
	ruff format --line-length 100 $(PY_FILES)
	shfmt -i 4 -ci -w $(SH_FILES)

format-check: ## is all code formatted?
	clang-format --dry-run -Werror $(C_FILES)
	ruff format --line-length 100 --check $(PY_FILES)
	shfmt -i 4 -ci -d $(SH_FILES)

install: all ## DESTDIR and OPTIONS=-DCMAKE_INSTALL_PREFIX=... work as usual
	$(CMAKE) --install $(BUILD)

clean:
	$(CMAKE) -E rm -rf $(BUILD) $(BUILD)-sanitize $(BUILD)-threads $(BUILD)-fuzz

help:
	@sed -n 's/^\([a-z-]*\):.*## /  \1: /p' Makefile
