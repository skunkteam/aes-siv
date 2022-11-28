default: test build

alias t := test
alias b := build

# Enable the WeakRef support to try to cleanup objects that were not freed using `.free()`
export WASM_BINDGEN_WEAKREF := "1"

# Enable Reference Types (not supported yet in NodeJS).
# export WASM_BINDGEN_EXTERNREF := "1"

# Use wasm-pack to test the library in NodeJS.
test:
    wasm-pack test --node

# Use wasm-pack to build the library into the `pkg` directory
build: clean
    wasm-pack build --target nodejs --scope skunkteam

clean:
    rm -rf pkg/

