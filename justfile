default: test build

alias t := test
alias b := build

# Use wasm-pack to test the library in NodeJS.
test:
    wasm-pack test --release --node

# Use wasm-pack to build the library into the `pkg` directory
build: clean
    wasm-pack build --target nodejs --scope skunkteam --weak-refs
    # Note:
    # --weak-refs: Using WeakRef support to try to cleanup objects that were not freed using `.free()`

clean:
    rm -rf pkg/
