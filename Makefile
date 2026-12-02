# SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0

.PHONY: help core core-check core-test sdk-test os os-image os-repro-check \
	os-image-mkosi os-repro-check-mkosi

help:
	@echo "dstack monorepo targets:"
	@echo "  core        build the Rust workspace"
	@echo "  core-check  check the Rust workspace"
	@echo "  core-test   test the Rust workspace with the simulator"
	@echo "  sdk-test    run all public SDK tests"
	@echo "  os          build the guest OS natively with the default (mkosi) backend"
	@echo "  os-image    build one production guest image with mkosi in the pinned container"
	@echo "  os-repro-check  build twice with mkosi and compare outputs byte for byte"

core:
	cargo build --manifest-path dstack/Cargo.toml

core-check:
	cargo check --manifest-path dstack/Cargo.toml --workspace

core-test:
	./dstack/run-tests.sh

sdk-test:
	cd sdk && ./run-tests.sh

os:
	./os/build.sh

os-image:
	./os/mkosi/repro-build/repro-build.sh

os-repro-check:
	./os/mkosi/repro-build/repro-build.sh -c

# Aliases kept for existing callers.
os-image-mkosi: os-image

os-repro-check-mkosi: os-repro-check
