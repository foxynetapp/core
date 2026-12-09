# Building and testing

## Toolchain

- Rust stable (edition 2024, workspace resolver 3; CI uses the latest stable). `rustup` recommended.
- A C compiler for bundled SQLite (`rusqlite`, `bundled` feature): the system toolchain on Linux/macOS, MSVC on
  Windows.
- For Android libraries: the Android NDK (r28+; 16 KB pages) and [`cargo-ndk`](https://github.com/bbqsrc/cargo-ndk).

## Workspace layout

```
Cargo.toml            workspace: members, shared versions, shared dependencies
crates/module         foxy-module
crates/core           foxy-core   (features: one per protocol, all default)
crates/ffi            foxy-ffi    (lib name "foxy": cdylib + staticlib + rlib; bin uniffi-bindgen)
crates/protocols/*    one crate per protocol
i18n/<locale>/*.ftl   Fluent catalogs, embedded into foxy-core at compile time
```

All crates share `version`, `edition` and `license` from `[workspace.package]`. Protocol crates are referenced
through `[workspace.dependencies]`.

## Common commands

```sh
cargo build --workspace                 # everything, debug
cargo test --workspace                  # unit, golden and FFI tests
cargo test -p foxy-core                 # core only
cargo test -p foxy-vless                # one protocol
cargo build -p foxy-ffi --release       # libfoxy for the host
```

### A smaller core

Protocols are Cargo features of `foxy-core`. To build without some:

```sh
cargo build -p foxy-core --no-default-features --features vless,trojan,wireguard
```

The registry, import, forms, exports and generation all follow the feature set.

## Mobile library and bindings

`foxy-ffi` is built with [UniFFI](https://mozilla.github.io/uniffi-rs/) 0.33 in library mode. The bindings are
generated from the compiled library, so build the library first.

### Android

```sh
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk
export ANDROID_NDK_HOME=/path/to/ndk
# 16 KB page alignment (Play requirement); NDK r28+ does it already, the flag keeps older NDKs right
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
cargo ndk -t arm64-v8a -t x86_64 --platform 26 -o out/jniLibs build -p foxy-ffi --release

cargo run -p foxy-ffi --features bindgen --bin uniffi-bindgen -- \
  generate --library out/jniLibs/arm64-v8a/libfoxy.so --language kotlin --out-dir out/kotlin
```

The output is `out/jniLibs/<abi>/libfoxy.so` and `out/kotlin/uniffi/foxy/foxy.kt`. The Kotlin side needs
[JNA](https://github.com/java-native-access/jna) (`net.java.dev.jna:jna`, `@aar` on Android).

## Tests

- **Unit tests** live next to the code (`src/**/tests.rs`).
- **Golden tests** (`crates/core/golden/`) pin the exact engine configs generated for representative plans. A
  change to generation shows up as a golden diff. Review it, then update the files.
- **Fixtures** (`crates/core/fixtures/`) are sample subscriptions (USUB full/partial, Xray JSON). Every address
  in fixtures and goldens is a documentation address (`example.com`, `203.0.113.0/24`, `198.51.100.0/24`…).
- **Contract tests** (`crates/core/tests/contract.rs`) run the engines' own validators on the golden configs:
  `xray run -test`, `sing-box check`, and `sing-box rule-set compile/decompile` against core's `.srs` writer.
  They look for the validators in `tools/` at the workspace root (git-ignored). Without them the tests print
  `SKIPPED` and pass. Set `FOXY_CONTRACT=require` to make a missing validator fail.

  ```sh
  mkdir -p tools
  GOBIN=$PWD/tools go install github.com/xtls/xray-core/main@<version> && mv tools/main tools/xray
  GOBIN=$PWD/tools go install -tags with_quic,with_gvisor,with_utls,with_wireguard,with_openvpn,with_openconnect,with_tailscale,with_naive_outbound \
    github.com/sagernet/sing-box/cmd/sing-box@<version>
  FOXY_CONTRACT=require cargo test -p foxy-core --test contract
  ```

  Use the engine versions your platform ships. `with_naive_outbound` needs cgo and cronet, so build sing-box on
  Linux for the NaiveProxy goldens.

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request:

| Job | What |
|---|---|
| `test` | `cargo test --workspace --locked` on Linux, Windows and macOS |
| `android` | `cargo ndk` build of `libfoxy.so` for arm64-v8a and x86_64, plus the Kotlin bindings |

`.github/workflows/release.yml` runs on a `v*` tag. It runs the tests, builds the Android libraries and Kotlin
bindings, and publishes a GitHub release with:

- `foxy-core-<tag>-android.tar.gz`: `jniLibs/<abi>/libfoxy.so` and `kotlin/uniffi/foxy/foxy.kt`;
- `SHA256SUMS`.

Tags containing `-` (`v0.1.0-beta`) are published as pre-releases.

## Versioning

The workspace version in `Cargo.toml` is the core version. Release tags are `v<version>[-pre]`. Breaking API
changes bump the minor version while the major version is 0.
