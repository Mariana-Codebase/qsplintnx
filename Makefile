# QSplintNX build
#
#   make            host build of the portable core + unit tests (Linux/WSL, gcc or clang)
#   make test       run host unit tests
#   make sanitize   unit tests under ASan + UBSan
#   make fuzz       libFuzzer target for the rule parser (needs clang)
#   make bench      host micro-benchmark of the engine
#   make qnx        cross-build QNX binaries (needs: source ~/qnx800/qnxsdp-env.sh)
#
# Only the Commander edits this file. Teams flag needed changes.

CC      ?= cc
CSTD    := -std=c11 -D_POSIX_C_SOURCE=200809L
WARN    := -Wall -Wextra -Wshadow -Wpointer-arith -Wstrict-prototypes -Wmissing-prototypes -Werror
CFLAGS  ?= -O2 -g
INC     := -Iinclude -Isrc/core
BUILD   := build/host

CORE_SRC := src/core/msg.c src/core/rules_lexer.c src/core/rules_parser.c \
            src/core/rules_format.c src/core/engine.c src/core/ratelimit.c \
            src/core/learn.c src/core/log.c src/core/identity.c
CORE_OBJ := $(CORE_SRC:src/core/%.c=$(BUILD)/core/%.o)

# Ruleset signing. The ed25519 reference (third_party) is vendored verbatim and
# built with warnings off; splint_sig.c is our wrapper and built normally.
SIG_INC        := -Ithird_party/ed25519-ref
SIG_VENDOR_SRC := third_party/ed25519-ref/ed25519.c third_party/ed25519-ref/fe25519.c \
                  third_party/ed25519-ref/ge25519.c third_party/ed25519-ref/sc25519.c \
                  third_party/ed25519-ref/verify.c third_party/ed25519-ref/sha512-hash.c \
                  third_party/ed25519-ref/sha512-blocks.c
SIG_VENDOR_OBJ := $(SIG_VENDOR_SRC:%.c=$(BUILD)/%.o)
SIG_WRAP_OBJ   := $(BUILD)/core/splint_sig.o $(BUILD)/core/keyring.o

TESTS    := test_lexer test_rules test_engine test_learn test_log test_sig test_keyring test_demo_rules
TEST_BIN := $(TESTS:%=$(BUILD)/tests/%)

.PHONY: all host test sanitize fuzz bench qnx clean splint-sign
all: host
host: $(BUILD)/libsplintcore.a $(TEST_BIN)

$(BUILD)/core/%.o: src/core/%.c include/splint/*.h src/core/*.h
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(WARN) $(CFLAGS) $(INC) -c $< -o $@

$(BUILD)/libsplintcore.a: $(CORE_OBJ)
	ar rcs $@ $^

# Vendored ed25519 reference: compile verbatim with warnings off.
$(BUILD)/third_party/ed25519-ref/%.o: third_party/ed25519-ref/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) -w $(CFLAGS) $(SIG_INC) -c $< -o $@

# Our signing wrapper and keyring: normal warnings.
$(BUILD)/core/splint_sig.o $(BUILD)/core/keyring.o: $(BUILD)/core/%.o: src/core/%.c include/splint/splint_sig.h include/splint/keyring.h
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(WARN) $(CFLAGS) $(INC) $(SIG_INC) -c $< -o $@

$(BUILD)/libsplintsig.a: $(SIG_VENDOR_OBJ) $(SIG_WRAP_OBJ)
	ar rcs $@ $^

$(BUILD)/tests/%: tests/%.c tests/test_util.h $(BUILD)/libsplintcore.a $(BUILD)/libsplintsig.a
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(WARN) $(CFLAGS) $(INC) $(SIG_INC) -Itests $< $(BUILD)/libsplintcore.a $(BUILD)/libsplintsig.a -lpthread -o $@

# Offline signing tool (host).
splint-sign: $(BUILD)/splint-sign
$(BUILD)/splint-sign: tools/splint-sign/splint-sign.c $(BUILD)/libsplintsig.a
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(WARN) $(CFLAGS) $(INC) $(SIG_INC) $< $(BUILD)/libsplintsig.a -o $@

test: host
	@set -e; for t in $(TEST_BIN); do echo "== $$t"; $$t; done; echo "ALL TESTS PASSED"

# Uses gcc: this environment ships clang without the sanitizer runtimes.
sanitize:
	$(MAKE) BUILD=build/san CC=gcc CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all" test

fuzz:
	@mkdir -p build/fuzz
	clang $(CSTD) -g -O1 -fsanitize=fuzzer,address,undefined $(INC) tests/fuzz_rules.c $(CORE_SRC) -o build/fuzz/fuzz_rules
	@echo "run: build/fuzz/fuzz_rules -max_total_time=60 tests/corpus"

bench: $(BUILD)/libsplintcore.a
	@mkdir -p $(BUILD)/bench
	$(CC) $(CSTD) $(WARN) -O2 $(INC) bench/bench_engine.c $(BUILD)/libsplintcore.a -lpthread -o $(BUILD)/bench/bench_engine
	$(BUILD)/bench/bench_engine

# ---------------------------------------------------------------- QNX ----
QCC      ?= qcc
QARCH    ?= gcc_ntox86_64
QBUILD   := build/qnx-$(QARCH)
QFLAGS   := -V$(QARCH) $(CSTD) -D_QNX_SOURCE -Wall -Wextra -Werror -O2 -g $(INC)
# make qnx PRODUCTION=1 refuses to build splintd while the keyring trusts the
# public demo key (include/splint/splint_pubkey.h, docs/INTEGRITY.md).
ifeq ($(PRODUCTION),1)
QFLAGS   += -DSPLINT_PRODUCTION
endif
# splintd uses secpol_resmgr_attach (SPLINT_USE_SECPOL defaults to 1). To drop it and
# fall back to resmgr_attach: make qnx SPLINT_SECPOL_LIB= QFLAGS="$(QFLAGS) -DSPLINT_USE_SECPOL=0"
SPLINT_SECPOL_LIB ?= -lsecpol

QNX_SPLINTD := src/qnx/splintd_main.c src/qnx/interpose.c src/qnx/backend.c \
               src/qnx/ctl.c src/qnx/clientinfo.c

QSIG_OBJ := $(SIG_VENDOR_SRC:%.c=$(QBUILD)/%.o)

qnx:
	@test -n "$(QNX_TARGET)" || { echo "QNX_TARGET not set: source ~/qnx800/qnxsdp-env.sh"; exit 1; }
	@mkdir -p $(QBUILD) $(QBUILD)/third_party/ed25519-ref
	@for s in $(SIG_VENDOR_SRC); do \
	    o=$(QBUILD)/$${s%.c}.o; \
	    echo "$(QCC) -V$(QARCH) $(CSTD) -D_QNX_SOURCE -w -O2 -g $(SIG_INC) -c $$s -o $$o"; \
	    $(QCC) -V$(QARCH) $(CSTD) -D_QNX_SOURCE -w -O2 -g $(SIG_INC) -c $$s -o $$o || exit 1; \
	done
	$(QCC) $(QFLAGS) $(SIG_INC) $(QNX_SPLINTD) $(CORE_SRC) src/core/splint_sig.c src/core/keyring.c $(QSIG_OBJ) $(SPLINT_SECPOL_LIB) -o $(QBUILD)/splintd
	$(QCC) $(QFLAGS) tools/splintctl/splintctl.c src/core/log.c src/core/msg.c src/core/identity.c -o $(QBUILD)/splintctl
	$(QCC) $(QFLAGS) -Idemo/include demo/vendor_can/vendor_can.c -o $(QBUILD)/vendor_can
	$(QCC) $(QFLAGS) -Idemo/include demo/clients/can_client.c -o $(QBUILD)/can_client
	$(QCC) $(QFLAGS) -Idemo/include demo/clients/exploit.c -o $(QBUILD)/exploit
	$(QCC) $(QFLAGS) -Idemo/include demo/clients/fwdtest.c -o $(QBUILD)/fwdtest
	$(QCC) $(QFLAGS) demo/clients/sertest.c -o $(QBUILD)/sertest
	$(QCC) $(QFLAGS) -Idemo/include demo/clients/conctest.c -o $(QBUILD)/conctest
	$(QCC) $(QFLAGS) -Idemo/include bench/bench_ipc.c -o $(QBUILD)/bench_ipc
	@echo "QNX binaries in $(QBUILD)"

clean:
	rm -rf build
