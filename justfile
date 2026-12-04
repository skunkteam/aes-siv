default: test

alias t := test
alias b := build

# Run all test suites (Rust host, WASM via wasm-pack, and Node.js pkg suite).
test: test-rust test-node

# Run native Rust host tests and WASM tests in Node.js via wasm-pack.
test-rust:
    cargo test
    wasm-pack test --release --node

# Run the full Node.js regression suite against the built `pkg/` artifact.
test-node: build
    node --expose-gc --test tests/js/*.test.mjs

# Run only the backend-agnostic contract suite (portable via AES_SIV_MODULE / AES_SIV_BACKEND).
test-contract:
    node --test tests/js/contract.*.test.mjs

# Use wasm-pack to build the library into the `pkg` directory.
build: clean
    wasm-pack build --target nodejs --scope skunkteam --weak-refs
    # Note:
    # --weak-refs: Using WeakRef support to try to cleanup objects that were not freed using `.free()`

clean:
    rm -rf pkg/
