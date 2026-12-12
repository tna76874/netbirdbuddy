# Build netbirdbuddy entirely in containers: nothing but docker (or podman) on the host.
#
#   make test        cargo fmt --check, clippy, unit tests
#   make build       static Linux binary for this machine  -> dist/
#   make dist        every release target + SHA256SUMS     -> dist/
#   make shell       a shell in the build container
#
#   make version                     current version, tags, what is not pushed yet
#   make release                     tag the version in Cargo.toml as it is (first release)
#   make release BUMP=patch          bump (patch|minor|major), test, commit, tag
#   make release VERSION=1.4.0       set an exact version, test, commit, tag
#   make push                        push main + the release tag -> GitHub builds the release
#   (PUSH=1 on release pushes right after; YES=1 skips the questions)
#
# CONTAINER=podman make …   uses podman. Cargo caches live in named volumes (netbirdbuddy-*),
# `make clean-cache` removes them.

CONTAINER ?= docker
# cargo-zigbuild: Rust + zig, cross-compiles to Linux (musl), Windows and macOS
IMAGE     ?= ghcr.io/rust-cross/cargo-zigbuild:0.24.1
OWNER     := $(shell id -u):$(shell id -g)

LINUX_TARGETS   := x86_64-unknown-linux-musl aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf
WINDOWS_TARGETS := x86_64-pc-windows-gnu
MACOS_TARGETS   := x86_64-apple-darwin aarch64-apple-darwin
TARGETS         ?= $(LINUX_TARGETS) $(WINDOWS_TARGETS) $(MACOS_TARGETS)

HOST_ARCH := $(shell uname -m)
ifneq ($(filter aarch64 arm64,$(HOST_ARCH)),)
  HOST_TARGET := aarch64-unknown-linux-musl
else
  HOST_TARGET := x86_64-unknown-linux-musl
endif

Z := $(if $(filter podman,$(CONTAINER)),:Z,)

# root in the container (rootless podman: that is you); the named volumes keep toolchain
# targets and the crate registry between runs (filled from the image on first use)
DOCKER_RUN = $(CONTAINER) run --rm \
	-v $(CURDIR):/src$(Z) -w /src \
	-v netbirdbuddy-rustup:/usr/local/rustup \
	-v netbirdbuddy-cargo:/usr/local/cargo/registry \
	$(IMAGE)
# docker: give the build output back to the user that runs make (rootless podman: root in
# the container is the user already, a chown would map to a sub-uid)
CHOWN := $(if $(filter podman,$(CONTAINER)),true,chown -R $(OWNER) /src/target)
RUN = $(DOCKER_RUN) sh -ec 'trap "$(CHOWN) 2>/dev/null || true" EXIT; '"$$CMD"

.PHONY: all test build dist shell clean clean-cache version release push
all: test build

test: export CMD = rustup component add rustfmt clippy >/dev/null; \
	cargo fmt --check; cargo clippy --all-targets -- -D warnings; cargo test
test:
	$(RUN)

build: export CMD = rustup target add $(HOST_TARGET) >/dev/null; \
	cargo zigbuild --release --locked --target $(HOST_TARGET)
build:
	$(RUN)
	mkdir -p dist && cp target/$(HOST_TARGET)/release/netbirdbuddy dist/netbirdbuddy
	@echo "dist/netbirdbuddy ($(HOST_TARGET))"

dist: export CMD = rustup target add $(TARGETS) >/dev/null; \
	for t in $(TARGETS); do cargo zigbuild --release --locked --target $$t; done
dist:
	$(RUN)
	rm -rf dist && mkdir -p dist
	@for t in $(TARGETS); do \
		case $$t in *windows*) ext=.exe ;; *) ext= ;; esac; \
		cp target/$$t/release/netbirdbuddy$$ext dist/netbirdbuddy-$$t$$ext; \
	done
	cd dist && { sha256sum netbirdbuddy-* 2>/dev/null || shasum -a 256 netbirdbuddy-*; } > SHA256SUMS && cat SHA256SUMS

shell:
	$(CONTAINER) run --rm -it -v $(CURDIR):/src$(Z) -w /src -v netbirdbuddy-rustup:/usr/local/rustup \
		-v netbirdbuddy-cargo:/usr/local/cargo/registry $(IMAGE) bash

clean:
	rm -rf dist target

clean-cache:
	-$(CONTAINER) volume rm netbirdbuddy-cargo netbirdbuddy-rustup

# version manager (scripts/release.sh): checks branch, clean tree and origin before it changes
# anything, asks before commit, tag and push
version:
	@sh scripts/release.sh status

release:
	@if [ -n "$(VERSION)" ] && [ -n "$(BUMP)" ]; then echo "VERSION or BUMP, not both"; exit 1; fi
	@MAKE="$(MAKE)" CONTAINER="$(CONTAINER)" sh scripts/release.sh release "$(VERSION)$(BUMP)"

push:
	@sh scripts/release.sh push
