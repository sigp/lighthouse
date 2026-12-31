# To download/extract nightly tests, run:
# CONSENSUS_SPECS_TEST_VERSION=nightly make
CONSENSUS_SPECS_TEST_VERSION ?= v1.7.5
CONSENSUS_SPECS_TEST_CACHE ?= ./.vector-cache
OUTPUT_DIR := ./consensus-spec-tests

# The compliance tarball only contains minimal preset vectors. It also contains
# consensus-specs source directories, so extraction is scoped to the test vectors.
COMPLIANCE_FORKS ?= fulu gloas

.PHONY: all clean clean-archives clean-test-files

all:
	CONSENSUS_SPECS_TEST_SOURCE="$(CONSENSUS_SPECS_TEST_SOURCE)" \
		./download_test_vectors.sh "$(CONSENSUS_SPECS_TEST_VERSION)" "$(CONSENSUS_SPECS_TEST_CACHE)" \
		"$(OUTPUT_DIR)" $(COMPLIANCE_FORKS)

clean: clean-archives clean-test-files

clean-archives:
	rm -rf "$(CONSENSUS_SPECS_TEST_CACHE)"

clean-test-files:
	rm -rf "$(OUTPUT_DIR)"
