#!/bin/bash

rm -rf pkg/
wasm-pack build --target nodejs --scope skunkteam
