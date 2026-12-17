# Architecture

## Design philosophy

**Core decides; platforms do.** Everything a VPN client decides is the same on every operating system: which
server, which settings win, what an engine config looks like, what a subscription means, what to retry. That logic
lives here, once. A platform shell only does what needs the OS: drawing, sockets, the TUN device, running engines.

**Pure.** foxy-core does no network I/O, makes no OS calls and never reads a clock.

- Time comes in as an argument (`now: UnixSecs`).
- Randomness comes in as bytes from the shell (key generation, OAuth PKCE, SPAKE2).
- I/O goes out as a typed [`IoSpec`](../crates/core/src/io_spec.rs) ("fetch this URL with these headers",
  "measure the latency of this server"). The shell performs it and hands the raw result back with
  `Core::report_io`.

So every behaviour is deterministic and unit-testable, and two platforms given the same inputs behave the
same.

**Every user is a power user.** Core exposes every setting of every protocol as a native form. There is no
"advanced mode" and no raw JSON editor. A protocol's whole document is reachable through typed fields.

**Nothing silent.**

- An import reports every entry, either imported or skipped with a reason.
- A capability the platform or protocol can't honour is reported as a gap, never applied half-way. A gap never
  blocks connecting.
- Log lines are redacted in one place (`logs.rs`), so no platform leaks a credential by forgetting.

**Typed boundaries.** The connect plan a UI sends to the privileged runner is typed data: never native config
text, file paths, plugins or scripts. The runner generates engine configs itself from the plan.

**No telemetry.** Core has no analytics, crash reporting or phone-home of any kind. The only requests are those
the user's own configuration asks for (subscriptions, geo files, latency and speed tests).

## Crates

```
crates/
  module/              foxy-module: the contract between core and a protocol module
  core/                foxy-core: model, storage, import, settings, routing, generation, session
  ffi/                 foxy-ffi: UniFFI bindings (libfoxy) for mobile shells (Kotlin today)
  protocols/
    xray-common/       shared VLESS/VMess/Trojan/… stream settings, forms and USUB mapping
    systemvpn-common/  shared IKEv2/L2TP/SSTP/PPTP behaviour
    vless/ vmess/ trojan/ shadowsocks/ hysteria/ hysteria2/ tuic/ anytls/ snell/ naive/
    socks/ http/ ssh/ wireguard/ amneziawg/ openvpn/ openconnect/ masque/ tailscale/
    tailcat/ ikev2/ l2tp/ sstp/ pptp/
i18n/
  en/ fa/              Fluent catalogs (core.ftl: core's messages, ui.ftl: the shells' screen text)
```

Each protocol is a crate and a Cargo feature of `foxy-core` (all on by default). `registry.rs` is the
compile-time list. Turning a feature off removes the protocol everywhere: import, forms, exports, generation.

## foxy-core modules

| Module | Responsibility |
|---|---|
| `api` | `Core`, the UI-side API. Every method is `async` but runs synchronously inside (SQLite is local and fast); call from a background executor. |
| `model` | Groups, servers, subscriptions, provider display data. |
| `store` | SQLite persistence (`foxy.db`, bundled SQLite). Migrations are numbered by `PRAGMA user_version`; module documents migrate through their module on open. |
| `import` | Container formats (links, Base64, Xray JSON, SIP008, USUB, config text) → entries → the owning module. |
| `meta` | Subscription metadata from the de-facto headers (`subscription-userinfo`, `profile-update-interval`…). |
| `usub` | The USUB standard: sniffing, decoding protobuf/JSON, merging partial bodies, signing, login (OAuth 2.0 + PKCE), logos, notices. |
| `settings` | Global settings, group and server overrides, and resolution (server → group → global). |
| `caps` | Intersection of what the user asked for, what the protocol supports and what the platform implements; reports gaps. |
| `routing` | Abstract rules (domain / IP-CIDR / geo / app → Proxy / Direct / Block) and their Xray and sing-box forms. |
| `geo`, `assets` | Xray `geoip.dat` / `geosite.dat` and sing-box `.srs`, bytes in / bytes out; content-addressed assets for the runner. |
| `plan` | The typed `ConnectPlan` and the runtime slots the runner fills (resolved IPs, ports, bridge accounts). |
| `generate` | Native engine configs from a plan server (Xray, sing-box, WireGuard, AmneziaWG, OpenVPN, system VPN). |
| `resolver` | Server-host resolution for the runner: system DNS or DoH, then pinned into every engine config. |
| `session` | The connection state machine (see below). |
| `speedtest` | Speed test plan and the maths over raw samples (median latency, jitter, 90th-percentile throughput). |
| `share` | Share options: links, QR (multi-part), Foxy links, "Copy as" for other clients, system VPN profiles, LAN send/receive. |
| `keygen` | Values behind the editor's "Generate" buttons (X25519 keys, UUIDs, passwords) from shell-provided randomness. |
| `tray` | The desktop tray menu for a state: labels, flags, checks, caps and order, the tooltip. |
| `logs` | Log levels, components, the file line format and redaction of secrets. |
| `i18n` | The Fluent catalogs; core hands out message ids, shells format. |
| `events` | One `EventSink`: invalidations ("groups changed: re-read"), session state, notices. |

## Data flow

```
          ┌───────────── UI shell ──────────────┐            ┌──────── runner (VPN service) ────────┐
 user ──► │ screens ──► Core (api) ──► SQLite   │            │  FoxySession (session state machine) │
          │              │    ▲                 │  ConnectPlan│        │ Effects        ▲ Facts      │
          │              │    │ report_io       │ ──────────► │        ▼                │            │
          │      IoSpec  ▼    │                 │            │  generate ──► engines (Xray, sing-box,│
          │         shell does the HTTP / probe │            │               WireGuard, IKE…)       │
          └─────────────────────────────────────┘            └──────────────────────────────────────┘
```

1. The UI calls `Core` (import, edit, settings). Core stores and emits `Event`s; the UI re-reads.
2. When core needs the network (a subscription refresh, a logo, a geo file, a latency test), it returns an
   `IoSpec`. `Core::due(now)` lists everything that is due and the next time to ask again.
3. To connect, the UI asks `Core::connect_plan(target)`, a typed plan with every candidate server already
   resolved through the settings layers. It hands the plan to the runner.
4. The runner feeds the plan into the session state machine and executes its effects.

## The session state machine

`session.rs` runs inside the runner and never reads a clock:

```
runner: effects = session.handle(now, input)   // Input: Start(plan) | Stop | Fact(..) | Wake | Resumed
        execute effects                         // Effect: Start{server, generated} | StopEngines |
                                                //         NeedAssets | Emit(event) | Probe{url, timeout}
        sleep until session.next_wake()  →  Input::Wake
```

Facts report what the runner saw: up, failed (classified as engine start, tunnel lost, unreachable, DNS
failed, no network or server certificate refused), network changed, traffic stats, probe result, asset stored or failed. The machine owns retries, failover to the next candidate, balancer health checks and reconnect policy
(each module declares its own `Reconnect`). `Resumed` covers sleep and hibernation, when deadlines may have
jumped.

## Capabilities

`PlatformCaps` (engines, traffic modes, latency methods, per-app routing, kill switch) is given at `Core::open`.
Each module declares `ModuleCaps`. `caps.rs` intersects them with the user's resolved settings and reports
only gaps, as Fluent message ids. Gaps are shown, never block, and never produce "weak" labels.

## Settings resolution

Settings live at three levels: global, group, server. Subscription servers have no per-server overrides.
`Core::resolved(server)` walks server → group → global per field and returns the effective value with where
it came from, so the UI can show "inherited from group".

## Storage and secrets

One SQLite file, `foxy.db`, in the shell's data directory. Credentials are stored in plain text, protected by
the OS's app sandbox. Logs must redact them, and `logs::redact` does that for every platform.

## FFI

`foxy-ffi` builds `libfoxy` (cdylib + staticlib) with [UniFFI](https://mozilla.github.io/uniffi-rs/). It's a
thin layer:

- `FoxyCore`: the `Core` API with scalars typed and core's serde types passed as JSON strings (forms and
  documents are already `serde_json::Value`).
- `FoxySession`: the session state machine for the runner.
- `EventListener`: a foreign callback trait for core's events.
- Free functions that need no store: `plan_hosts`, `wg_runner`, key generation, QR parts, log redaction, the
  LAN share helpers, locale helpers (`is_rtl`, `localize_digits`).

Methods block. Shells call them off the main thread.
