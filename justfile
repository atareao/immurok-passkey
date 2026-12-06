set shell := ["bash", "-uc"]

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

lint:
    cargo clippy --all-targets -- -D warnings

test:
    cargo test --all

check: fmt-check lint test

build:
    cargo build --release

install:
    cargo install --path . --force

ext-check:
    node --check extension/inject.js
    node --check extension/content.js
    node --check extension/background.js
    jq -e . extension/manifest.json
