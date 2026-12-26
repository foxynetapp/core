# foxy-core

![24 VPN protocols in one Rust library, with a short code sample](docs/images/core-hero.png)

The shared core of **Foxy**, an open-source, provider-neutral, multi-protocol VPN client.

foxy-core is a Rust workspace that owns everything about a VPN client that doesn't touch the operating system:
the data model, storage, parsing share links and subscriptions, protocol forms and validation, settings
resolution, routing, native engine config generation, and the connection state machine. Platform apps are thin
shells around it. They draw the UI, do the network I/O core asks for, and run the engines core configures.

> Status: **1.2.0**.

## What it does

- **24 protocols** behind one module contract: VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC,
  AnyTLS, Snell, NaiveProxy, SOCKS, HTTP, SSH, WireGuard, AmneziaWG, OpenVPN, OpenConnect, MASQUE (WARP),
  Tailscale, Tailcat, IKEv2, L2TP/IPsec, SSTP and PPTP.
- **Import everything**: share links, Base64 link lists, Xray JSON subscriptions, SIP008, native config files
  (`.conf`, `.ovpn`…) and [USUB](https://github.com/foxynetapp/usub), the open subscription standard, including
  its login flow, signing, partial updates and provider notices.
- **Generate native configs** for Xray-core, sing-box, WireGuard, AmneziaWG and OS VPN stacks, with routing rules
  (domain / IP / geo / app → proxy, direct or block), DNS, IPv6 policy and kill switch.
- **Share**: every server can be exported as a link, QR code, profile file or Foxy link, and sent to another
  device on the LAN with an 8-digit code (SPAKE2 + ChaCha20-Poly1305).
- **Pure**: no network I/O, no OS calls, no clock reads. Core asks for I/O and the shell reports the result.
  So the whole core is deterministic and testable, and every platform behaves the same.

## Quick start

```sh
git clone https://github.com/foxynetapp/core
cd core
cargo test --workspace
```

Build the mobile library (`libfoxy`) and its Kotlin bindings:

```sh
cargo install cargo-ndk
rustup target add aarch64-linux-android x86_64-linux-android
cargo ndk -t arm64-v8a -t x86_64 --platform 26 -o out/jniLibs build -p foxy-ffi --release
cargo run -p foxy-ffi --features bindgen --bin uniffi-bindgen -- \
  generate --library out/jniLibs/arm64-v8a/libfoxy.so --language kotlin --out-dir out/kotlin
```

See [docs/building.md](docs/building.md) for every target and for the contract tests.

## Using it from Rust

```rust
use std::sync::Arc;
use foxy_core::{Core, CoreConfig};

let core = Core::open(config, Arc::new(my_event_sink))?;
let preview = core.preview_import("vless://…").await?;   // nothing stored yet
let outcome = core.import("vless://…", group_id).await?;  // stored
let plan = core.connect_plan(target).await?;              // typed plan for the runner
```

Every method is `async` but never waits; call them from a background executor. See
[docs/architecture.md](docs/architecture.md).

## Documentation

| | |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Design philosophy, crates, data flow, the I/O contract, the session state machine |
| [docs/protocols.md](docs/protocols.md) | The module contract, engines, import formats, USUB, sharing, routing and geo files |
| [docs/building.md](docs/building.md) | Toolchain, features, FFI bindings, tests, CI and releases |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute, add a protocol, add a language |

## For developers: USUB

Providers who want their subscriptions to work in Foxy (and any other client) should publish
[USUB](https://github.com/foxynetapp/usub). It's an open, versioned subscription format (protobuf or JSON) with
typed per-protocol configs, account info, signing, login and provider notices. foxy-core implements it in
`crates/core/src/usub/` and `crates/module/src/usub.rs`.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).
