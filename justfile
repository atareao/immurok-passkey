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
    node --check extension/scripts/make-icons.mjs
    node --check extension/scripts/zip.mjs
    node --check extension/scripts/package.mjs
    jq -e . extension/manifest.json

ext-test:
    node --test "extension/test/unit/**/*.test.js"

# Regenera los PNG 16/32/48/128 (determinista, sin dependencias npm).
ext-icons:
    node extension/scripts/make-icons.mjs

# Empaqueta Chrome (+ Firefox AMO) en dist/. Requiere iconos generados.
ext-package: ext-check
    node extension/scripts/package.mjs
