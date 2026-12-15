default: test

alias t := test
alias b := build

# Run all core test suites (Rust host, WASM via wasm-pack, and Node.js suite).
test: test-rust test-node

# Run formatting and clippy lints for both host and wasm32 targets.
lint:
    cargo fmt --check
    cargo clippy --locked --all-targets --all-features -- -D warnings
    cargo clippy --locked --target wasm32-unknown-unknown --all-targets --all-features -- -D warnings

# Run native Rust host tests and WASM tests in Node.js via wasm-pack.
test-rust:
    cargo test --locked
    {{just_executable()}} _wasm-pack test --release --node -- --locked

# Run the full Node.js regression suite against the built `pkg/` artifact.
test-node: build
    node --expose-gc --test tests/js/*.test.mjs

# Run only the backend-agnostic contract suite (portable via AES_SIV_MODULE / AES_SIV_BACKEND).
test-contract:
    node --test tests/js/contract.*.test.mjs

# Run packaging, binary hygiene, and isolated offline npm tarball tests.
test-pack: build
    node --test tests/packaging.test.mjs

# Run TypeScript declaration verification (requires prior `npm ci`).
test-types:
    ./node_modules/.bin/tsc -p tests/js/tsconfig.json --noEmit

# Run the full local and CI verification gate.
check: lint test-rust test-node test-pack test-types

# Note:
# --weak-refs: Register a FinalizationRegistry fallback for unfreed Cipher instances.
# --no-pack / --no-gitignore / --no-typescript: Root package.json and js/ own packaging and types.

# Build the raw WASM and JS bindings into `pkg/` via wasm-pack.
build: clean-pkg
    {{just_executable()}} _wasm-pack build --target nodejs --weak-refs --no-pack --no-gitignore --no-typescript -- --locked

# Remove only generated wasm-pack outputs in `pkg/`.
clean-pkg:
    rm -rf pkg/

# Remove generated wasm-pack outputs and packaging smoke-test artifacts.
clean:
    rm -rf pkg/ tmp/pack-smoke/

# Invoke wasm-pack with consistent path-remapping RUSTFLAGS shared by `build` and `test-rust`.
_wasm-pack *args:
    #!/usr/bin/env bash
    set -euo pipefail
    root="$(pwd -P)"
    cargo_home="${CARGO_HOME:-$HOME/.cargo}"
    sep=$'\x1f'
    flags=()
    if [[ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
        IFS="$sep" read -r -a flags <<< "$CARGO_ENCODED_RUSTFLAGS"
    elif [[ -n "${RUSTFLAGS:-}" ]]; then
        read -r -a flags <<< "$RUSTFLAGS"
    fi
    flags+=(
        "--remap-path-prefix=${root}=/src"
        "--remap-path-prefix=${cargo_home}=/cargo"
    )
    if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
        flags+=("--remap-path-prefix=${CARGO_TARGET_DIR}=/target")
    fi
    encoded="$(IFS="$sep"; printf '%s' "${flags[*]}")"
    CARGO_ENCODED_RUSTFLAGS="$encoded" wasm-pack {{args}}
