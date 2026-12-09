#!/usr/bin/env bash
# Builds libfoxy.so for arm64-v8a and x86_64 (16 KB pages) and the Kotlin bindings into <out>/jniLibs and
# <out>/kotlin. Needs ANDROID_NDK_HOME, cargo-ndk and the two Android Rust targets.
set -euo pipefail
out=$(realpath -m "${1:?usage: android.sh <out>}")
: "${ANDROID_NDK_HOME:?}"
flags="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$flags" CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="$flags"
cargo ndk -t arm64-v8a -t x86_64 --platform 26 -o "$out/jniLibs" build -p foxy-ffi --release --locked
cargo run -q --locked -p foxy-ffi --features bindgen --bin uniffi-bindgen -- \
  generate --library "$out/jniLibs/arm64-v8a/libfoxy.so" --language kotlin --no-format --out-dir "$out/kotlin"
test -f "$out/jniLibs/arm64-v8a/libfoxy.so" -a -f "$out/jniLibs/x86_64/libfoxy.so"
