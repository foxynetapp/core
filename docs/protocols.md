# Protocols, formats and engines

## The module contract

`foxy-module` (`crates/module`) is the only thing a protocol crate depends on. A module owns one protocol and
implements `ProtocolModule`:

| Method | Purpose |
|---|---|
| `id`, `label` | Stable id stored with every server (`"vless"`), Fluent id of the display name |
| `data_version`, `migrate` | The protocol's settings are a versioned JSON document; old documents are upgraded on open |
| `parse(RawEntry)` | Recognise a share link, container entry, config file or USUB config; `None` = not mine |
| `endpoint`, `hosts`, `credential` | Host/port, every host the runner must resolve, the credential used for stable ids |
| `template`, `form`, `validate` | Starting document, the editor form (field keys are JSON pointers), all field and cross-field rules |
| `exports`, `export` | Share strategies (link, native file). Credentials are always included |
| `capabilities` | `ModuleCaps`: engine, traffic modes, latency methods, UDP, custom DNS, routing rules, IPv6 |
| `outbound` | The engine piece for a connect |
| `outbound_sing_box`, `l3_sing_box` | The same server on sing-box, only when the conversion is exact (never lossy) |
| `reconnect` | Recovery policy after a session was up and broke |

Core owns everything around a module: containers, storage, settings, routing, plans, the session.

### Forms

`FormSchema` describes the editor as data: `Section`s of `Field`s with kinds (text, number, toggle, choice,
list, secret, file…), `When` conditions to show a field, `Reference`s to other servers, and `Generate`
actions (keys, UUIDs, passwords). Shells render it natively. There is no JSON editor anywhere.

## Protocols and engines

| Protocol | Crate | Engine |
|---|---|---|
| VLESS (incl. REALITY, XHTTP), VMess, Trojan, Shadowsocks | `vless`, `vmess`, `trojan`, `shadowsocks` (+ `xray-common`) | Xray-core |
| SOCKS, HTTP | `socks`, `http` | Xray-core |
| MASQUE (incl. Cloudflare WARP) | `masque` | Xray-core |
| Hysteria, Hysteria2, TUIC, AnyTLS, Snell, NaiveProxy, SSH | `hysteria`, `hysteria2`, `tuic`, `anytls`, `snell`, `naive`, `ssh` | sing-box |
| OpenVPN, OpenConnect, Tailscale, Tailcat | `openvpn`, `openconnect`, `tailscale`, `tailcat` | sing-box |
| WireGuard | `wireguard` | sing-box, or a native WireGuard where the platform has one |
| AmneziaWG | `amneziawg` | amneziawg-go |
| IKEv2, L2TP/IPsec, SSTP, PPTP | `ikev2`, `l2tp`, `sstp`, `pptp` (+ `systemvpn-common`) | the OS's VPN stack, or the platform's own engine |

A platform declares the engines it ships in `PlatformCaps::engines`. A server whose engine is missing still
imports and edits. Connecting reports the gap.

### Proxy vs L3

Proxy protocols (Xray and sing-box outbounds) run behind a TUN. sing-box captures the traffic and forwards it to
the engine, with routing rules applied by the engine.

L3 tunnels (WireGuard, AmneziaWG, OpenVPN, system VPNs) carry IP packets. Without routing rules they get the
whole TUN. With routing rules, a sing-box front router sends each flow to the tunnel, the physical network or a
reject. On platforms with one VPN interface, the L3 engine sits behind a local bridge (`l3_bridge` in the plan
slots). The one-time "L3 routing" question (`Event::AskL3Routing`) lets the user choose between IP-only rules
and all rules for such servers.

## Import formats

`import.rs` detects the container and hands each entry to the module that claims it:

| `ContainerFormat` | Input |
|---|---|
| `Links` | Newline-separated share links |
| `Base64Links` | Base64 of the above (v2rayN style) |
| `XrayJson` | A JSON array of full Xray configs, or one config |
| `Sip008` | Shadowsocks SIP008 online config |
| `Usub` | [USUB](https://github.com/foxynetapp/usub), binary protobuf or JSON |
| `ConfigText` | One native file: wg-quick `.conf`, `.ovpn`, … |

Every entry ends up imported or in `skipped` with a reason. A flag emoji in a name becomes a country code. A
provider's stable key keeps server identity across refreshes. Entries without one are re-created.

Subscriptions also read the de-facto metadata headers (`subscription-userinfo`, `profile-update-interval`,
`profile-title`, `support-url`…, or the same keys as `#key: value` lines at the top of the body). Headers that try
to control the client (hide settings, force routing) are ignored on purpose. Happ's provider routing is read as
routing rules the user can see.

## USUB

[USUB](https://github.com/foxynetapp/usub) is the open subscription standard foxy-core implements in full
(`crates/core/src/usub/`, per-protocol mapping in each module's `parse(RawEntry::Usub)`):

- **Encodings**: protobuf (`application/vnd.usub.v1+protobuf`) and JSON (`application/vnd.usub.v1+json`), sniffed
  from the body.
- **Typed configs** per protocol, with account defaults filled in before the module sees them.
- **Partial bodies** overlaid on the stored sections (`merge`).
- **Account and display**: traffic, expiry, plan, support links, logos (light/dark, content-addressed),
  announcements, maintenance and deprecated flags.
- **Balancers** and automatic selection: maintenance and deprecated servers go last.
- **Moves and backups**: `moved_to` and backup URLs, with undo.
- **Signing**: detached Ed25519 signatures with key pinning. A new key needs the user's consent (`accept_new_key`).
- **Login**: OAuth 2.0 authorization code with PKCE (RFC 7636). Loopback or private-use-scheme redirects
  (RFC 8252). Tokens are refreshed by core's `due()` schedule.
- **Provider DNS and routing** as visible, overridable settings.

`usub://import` and `usub://login` deep links are parsed by `FoxyCore::deep_link`. They open a preview and never
import silently.

## Settings that shape a connect

| Setting | Values |
|---|---|
| Traffic mode | `Tun` (whole device), `SystemProxy`, `LocalProxy` |
| DNS | Server list (plain, DoH, DoT), provider DNS, resolver for server hosts (system or encrypted) |
| Routing | Ordered rules: domain / suffix / keyword / regex, IP-CIDR, geoip / geosite, app → Proxy / Direct / Block; local or remote rule sets |
| IPv6 | `Route`, `Block` (leak protection), `Leave` |
| Kill switch | Block traffic when the tunnel drops (platform permitting) |

Each resolves server → group → global (`Core::resolved`).

## Geo files and rule sets

`geo.rs` reads and writes Xray `geoip.dat` / `geosite.dat` (protobuf) and sing-box `.srs` rule sets, both ways
(`srs_to_dat`, `.dat` → `.srs` per category). A plan references geo files as content-addressed `AssetRef`s. The
runner stores bytes under `<asset_dir>/<sha256>.<ext>` and never handles paths from the UI. Remote rule sets
are fetched through `IoSpec` and verified before use.

## Sharing

`share.rs` builds everything the Share sheet offers for a server:

- the module's own link and native file;
- a **Foxy link** carrying every setting, for Foxy on any device;
- **Copy as** Clash/mihomo YAML, a sing-box outbound or an Xray outbound;
- profile files for system VPNs, Amnezia's `vpn://` key, and the details for manual setup;
- **multi-part QR** codes for payloads too big for one code;
- secrets to mask in previews.

**Send to a device** (`share/receive.rs`) works on the LAN only. The receiver shows an 8-digit code, and the
sender finds it by a UDP discovery probe. The code is a SPAKE2 password that never crosses the network. The
payload is sealed with ChaCha20-Poly1305 under the agreed key.

## Latency and speed test

Latency methods: `TcpConnect`, `Icmp`, `RealDelay` (an HTTP request through the server's outbound). Each module
lists the ones it supports in order of preference, and the platform's set picks the first that works.

The speed test (`speedtest.rs`) defaults to Cloudflare's public endpoints (no account, no cookies). It reports
median latency on a warm connection, jitter as the mean difference of consecutive samples, and throughput as
the 90th percentile of per-request rates over a growing size ladder. The shell performs the requests and core
does the maths. Nothing is stored.

## Logs

`logs.rs` gives every line a level and a component, defines the file format, and redacts credentials, user
names, UUIDs, keys, tokens, URL userinfo, paths and queries, plus server hosts on request. Runners redact before
a line is written or leaves the privileged side.

## Localisation

`i18n/<locale>/core.ftl` holds core's messages (validation, gaps, notices). `ui.ftl` holds the shells' screen
text, shared so every platform says the same thing. Core hands out Fluent ids and the catalog text
(`Core::catalog`); shells format. English and Persian ship today; Persian is right-to-left (`is_rtl`) with
localised digits.
