# The build is CMake's; these are short names for it. BUILD=folder, OPTIONS="-DQU_CRYPTO=openssl ..."
BUILD ?= build
OPTIONS ?=
JOBS ?= 4
SECONDS ?= 60
CMAKE ?= cmake

.PHONY: all test sanitize fuzz docs install clean help

all: ## the library, qupdate and qupdate-fetch
	$(CMAKE) -S . -B $(BUILD) -DQU_BUILD_FETCH=ON $(OPTIONS)
	$(CMAKE) --build $(BUILD) -j$(JOBS)

test: all ## all tests
	ctest --test-dir $(BUILD) -j$(JOBS) --output-on-failure

sanitize: ## all tests under the address and undefined-behaviour checkers
	$(MAKE) test BUILD=$(BUILD)-sanitize OPTIONS='$(OPTIONS) -DCMAKE_BUILD_TYPE=Debug \
	    -DCMAKE_C_FLAGS="-O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined"'

fuzz: ## guided fuzzing for SECONDS (60) with JOBS (4); needs CC=clang with libFuzzer
	$(CMAKE) -S . -B $(BUILD)-fuzz -DQU_BUILD_FUZZ=ON -DQU_BUILD_FETCH=ON $(OPTIONS)
	$(CMAKE) --build $(BUILD)-fuzz -j$(JOBS) --target guided qupdate-tool
	cd $(BUILD)-fuzz && sh ../tests/guided.sh $$PWD/qupdate $$PWD/tests/guided $(SECONDS) $(JOBS)

docs: ## the public interface as HTML, from the headers in include/; needs doxygen
	mkdir -p $(BUILD)
	(cat Doxyfile; echo 'OUTPUT_DIRECTORY = $(BUILD)/docs') | doxygen -
	@echo "$(BUILD)/docs/html/index.html"

install: all ## DESTDIR and OPTIONS=-DCMAKE_INSTALL_PREFIX=... work as usual
	$(CMAKE) --install $(BUILD)

clean:
	$(CMAKE) -E rm -rf $(BUILD) $(BUILD)-sanitize $(BUILD)-fuzz

help:
	@sed -n 's/^\([a-z]*\):.*## /  \1: /p' Makefile
