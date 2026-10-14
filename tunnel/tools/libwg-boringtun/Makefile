# SPDX-License-Identifier: Apache-2.0
#
# Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.

BUILDDIR ?= $(CURDIR)/build
DESTDIR ?= $(CURDIR)/out

RUST_TARGET_MAP_arm := armv7-linux-androideabi
RUST_TARGET_MAP_arm64 := aarch64-linux-android
RUST_TARGET_MAP_x86 := i686-linux-android
RUST_TARGET_MAP_x86_64 := x86_64-linux-android

RUST_TARGET := $(RUST_TARGET_MAP_$(ANDROID_ARCH_NAME))
RUST_TARGET_ENV := $(subst -,_,$(RUST_TARGET))

# Tell cargo to use the NDK cross compiler for build scripts (ring, ...).
CLANG_FLAGS := --target=$(TARGET) --sysroot=$(SYSROOT)
RUST_CFLAGS := $(CFLAGS)

# ring's pregenerated ARM assembly requires ARMv7-A in ARM (not Thumb) mode.
# The cc crate appends its own `--target=arm-none-linux-android` after these
# flags, which would lower the architecture, so pass an explicit -march/-marm
# (clang honors an explicit -march/-marm over the target's defaults).
ifeq ($(ANDROID_ARCH_NAME),arm)
RUST_CFLAGS := $(subst -mthumb,-marm,$(RUST_CFLAGS)) -march=armv7-a -marm
endif

export CC_$(RUST_TARGET_ENV) := $(CC) $(CLANG_FLAGS)
export CFLAGS_$(RUST_TARGET_ENV) := $(RUST_CFLAGS)

# rustc embeds absolute source paths in the object code (panic locations),
# even in stripped release builds. Remap the checkout root and the cargo home
# to fixed prefixes so the library is byte-identical no matter where the
# tree or the cargo registry lives.
REPO_ROOT := $(abspath $(CURDIR)/../../..)
CARGO_HOME_DIR := $(or $(CARGO_HOME),$(HOME)/.cargo)
RUST_REMAP := --remap-path-prefix=$(REPO_ROOT)=/wireguard-android \
              --remap-path-prefix=$(CARGO_HOME_DIR)=/cargo
# llvm-ar does not take --target; plain archiving of relocatable objects is
# the same for all Android ABIs.
export AR_$(RUST_TARGET_ENV) := $(CMAKE_AR)

STATIC_LIB := $(BUILDDIR)/$(RUST_TARGET)/release/liblibwg_boringtun.a

default: $(DESTDIR)/libwg-boringtun.so

# Use the system Rust toolchain if one is available; otherwise install a
# hermetic one into the Gradle user home, like the Go toolchain used to be.
# rustup verifies downloaded components against the sha256 hashes published
# in the channel manifest.
HAVE_RUSTUP := $(shell command -v rustup 2>/dev/null)
HAVE_CARGO := $(shell command -v cargo 2>/dev/null)

ifeq ($(HAVE_RUSTUP)$(HAVE_CARGO),)
RUSTUP_HOME := $(GRADLE_USER_HOME)/caches/rustup
CARGO_HOME := $(GRADLE_USER_HOME)/caches/cargo
export RUSTUP_HOME CARGO_HOME
export PATH := $(CARGO_HOME)/bin:$(PATH)

$(CARGO_HOME)/bin/rustup:
	mkdir -p "$(dir $@)"
	flock "$@.lock" -c ' \
	[ -f "$(CARGO_HOME)/bin/rustup.done" ] && exit 0; \
	curl --fail --silent -o "$@.sh" "https://sh.rustup.rs" && \
	sh "$@.sh" -y --no-modify-path --profile minimal --default-toolchain stable && \
	touch "$(CARGO_HOME)/bin/rustup.done"'
RUSTUP := $(CARGO_HOME)/bin/rustup

$(BUILDDIR)/$(RUST_TARGET).ready: $(CARGO_HOME)/bin/rustup
	mkdir -p "$(BUILDDIR)"
	$(RUSTUP) target add $(RUST_TARGET)
	touch $@
else
RUSTUP := $(HAVE_RUSTUP)

$(BUILDDIR)/$(RUST_TARGET).ready:
	mkdir -p "$(BUILDDIR)"
	$(RUSTUP) target add $(RUST_TARGET)
	touch $@
endif

$(STATIC_LIB): $(wildcard src/*.rs Cargo.toml Cargo.lock) \
    $(wildcard ../boringtun/Cargo.toml ../boringtun/src/lib.rs \
      ../boringtun/src/device/*.rs ../boringtun/src/noise/*.rs \
      ../boringtun/src/sleepyinstant/*.rs) \
    $(BUILDDIR)/$(RUST_TARGET).ready
	CARGO_TARGET_DIR=$(BUILDDIR) RUSTFLAGS="$(RUST_REMAP)" cargo build --release --lib --target $(RUST_TARGET)

$(DESTDIR)/libwg-boringtun.so: $(STATIC_LIB)
	mkdir -p "$(DESTDIR)"
	# The JNI export symbols are not referenced by anything in the archive, so
	# --whole-archive is needed to keep them (and the code behind them).
	$(CC) $(CLANG_FLAGS) -shared -Wl,-soname=libwg-boringtun.so -Wl,--build-id=none \
		-Wl,--whole-archive "$<" -Wl,--no-whole-archive -o "$@" -llog
