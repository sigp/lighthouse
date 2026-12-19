# To download/extract nightly tests, run:
# CONSENSUS_SPECS_TEST_VERSION=nightly make
CONSENSUS_SPECS_TEST_VERSION ?= v1.7.0
REPO_NAME := consensus-spec-tests
OUTPUT_DIR := ./$(REPO_NAME)

BLS_TEST_REPO_NAME := bls12-381-tests
BLS_TEST_VERSION := v0.1.1
BLS_TEST = bls_tests_yaml
BLS_OUTPUT_DIR := $(OUTPUT_DIR)/$(BLS_TEST_REPO_NAME)
BLS_BASE_URL := https://github.com/ethereum/$(BLS_TEST_REPO_NAME)/releases/download/$(BLS_TEST_VERSION)

COMPLIANCE_TEST = comptests
# v1.7.0 ships no compliance tarball, so take it from the latest release that has one.
COMPLIANCE_TEST_VERSION ?= v1.7.0-beta.6
# The compliance tarball only contains minimal preset vectors. It also contains
# consensus-specs source directories, so extraction is scoped to the test vectors.
COMPLIANCE_FORKS ?= fulu gloas
COMPLIANCE_BASE_URL := https://github.com/ethereum/consensus-specs/releases/download/$(COMPLIANCE_TEST_VERSION)

.PHONY: all clean

all: clean $(OUTPUT_DIR) $(BLS_OUTPUT_DIR)

clean:
	rm -rf *.tar.gz $(OUTPUT_DIR) $(BLS_OUTPUT_DIR)

$(OUTPUT_DIR):
	mkdir -p $(OUTPUT_DIR)
	./download_test_vectors.sh $(CONSENSUS_SPECS_TEST_VERSION)
	for test_tarball in *.tar.gz; do \
		tar -xzf $$test_tarball -C $(OUTPUT_DIR); \
		rm -f $$test_tarball; \
	done
	curl --progress-bar --location --remote-name --show-error --retry 3 --retry-all-errors --fail \
		$(COMPLIANCE_BASE_URL)/$(COMPLIANCE_TEST).tar.gz
	tar -xzf $(COMPLIANCE_TEST).tar.gz -C $(OUTPUT_DIR) \
		$(foreach fork,$(COMPLIANCE_FORKS),tests/minimal/$(fork)/fork_choice_compliance)
	rm -f $(COMPLIANCE_TEST).tar.gz

$(BLS_OUTPUT_DIR):
	mkdir -p $(BLS_OUTPUT_DIR)
	curl --progress-bar --location --remote-name --show-error --retry 3 --retry-all-errors --fail \
		$(BLS_BASE_URL)/$(BLS_TEST).tar.gz
	tar -xzf *.tar.gz -C $(BLS_OUTPUT_DIR)
	rm -f *.tar.gz
