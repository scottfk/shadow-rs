# Makefile - convenience targets for shadow-rs
#
# 20261204 - Created by Claude (claude.ai, Anthropic) - scottfk

REFERENCE ?= ../shadow

.PHONY: all reference check clippy fmt clean

all:
	cargo build --release

reference:
	tools/build-reference.sh $(REFERENCE)

check:
	@test -x $(REFERENCE)/src/passwd || tools/build-reference.sh $(REFERENCE)
	SHADOW_REFERENCE=$(abspath $(REFERENCE)) cargo test --release

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

clean:
	cargo clean
