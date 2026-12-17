//! The four system VPN modules share everything but their kind: the data document is
//! [`foxy_module::system_vpn::Profile`], entries come from Windows' `rasphone.pbk` (one `[Entry]` section per
//! entry, no credentials in it), and the engine piece is the profile as JSON for the OS's own stack.
//! No share format exists (a `.pbk` has no credentials), so nothing is exported yet.

use foxy_module::system_vpn::{Ikev2Auth, Kind, PppAuth, Profile};
use foxy_module::{
    Choice, Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema,
    L3Tunnel, LatencyMethod, ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry,
    Result, Section, TrafficMode,
};
use serde_json::Value;

/// One system VPN protocol. The thin protocol crates each export one of these as a constant.
pub struct SystemVpnModule(pub Kind);

/// The tunnel MTU the front router uses (PPP over IPsec/TLS leaves about this much).
const MTU: u16 = 1400;

/// A `rasphone.pbk` section: `[Name]` then `Key=Value` lines.
struct PbkEntry {
    name: String,
    host: String,
    /// `VpnStrategy`: 1/2 PPTP, 3/4 L2TP, 5/6 SSTP, 7/8 IKEv2, 0 or absent = automatic.
    strategy: u8,
}

/// `None` when the text isn't one rasphone.pbk entry.
fn pbk_entry(text: &str) -> Option<PbkEntry> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(';'));
    let name = lines
        .next()?
        .strip_prefix('[')?
        .strip_suffix(']')?
        .trim()
        .to_string();
    let (mut host, mut strategy) = (None, 0);
    for l in lines {
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            // the primary number; alternates repeat the key
            "phonenumber" => _ = host.get_or_insert_with(|| v.trim().to_string()),
            "vpnstrategy" => strategy = v.trim().parse().unwrap_or(0),
            _ => {} // device, dialing and IPsec policy keys: the OS picks them
        }
    }
    Some(PbkEntry {
        name,
        host: host?,
        strategy,
    })
}

fn kind_of(strategy: u8) -> Option<Kind> {
    match strategy {
        1 | 2 => Some(Kind::Pptp),
        3 | 4 => Some(Kind::L2tp),
        5 | 6 => Some(Kind::Sstp),
        7 | 8 => Some(Kind::Ikev2),
        _ => None,
    }
}

/// `host`, `host:port`, `v6` or `[v6]:port` (SSTP entries may carry a port).
fn split_host(s: &str) -> (String, Option<u16>) {
    if let Some((h, rest)) = s.strip_prefix('[').and_then(|r| r.split_once(']')) {
        return (
            h.to_string(),
            rest.strip_prefix(':').and_then(|p| p.parse().ok()),
        );
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse() {
            Ok(p) => (h.to_string(), Some(p)),
            Err(_) => (s.to_string(), None),
        },
        _ => (s.to_string(), None),
    }
}

impl SystemVpnModule {
    fn data(&self, v: &Value) -> Result<Profile> {
        let mut p: Profile = serde_json::from_value(v.clone())
            .map_err(|e| ModuleError::invalid("data", e.to_string()))?;
        p.kind = self.0; // the row's protocol decides, whatever the document says
        Ok(p)
    }

    fn parsed(&self, e: PbkEntry) -> Parsed {
        let (host, port) = split_host(&e.host);
        let profile = Profile {
            kind: self.0,
            host,
            port: port.filter(|_| self.0 == Kind::Sstp),
            ..Default::default()
        };
        let mut notes =
            vec!["rasphone.pbk has no sign-in details: enter the username and password".into()];
        if self.0 == Kind::L2tp {
            notes.push("enter the pre-shared key too".into());
        }
        Parsed {
            name: Some(e.name).filter(|n| !n.is_empty()),
            data: serde_json::to_value(profile).expect("serialisable"),
            notes,
        }
    }
}

fn choice(value: &'static str, label: &'static str) -> Choice {
    Choice { value, label }
}

impl ProtocolModule for SystemVpnModule {
    fn id(&self) -> &'static str {
        match self.0 {
            Kind::Ikev2 => "ikev2",
            Kind::L2tp => "l2tp",
            Kind::Sstp => "sstp",
            Kind::Pptp => "pptp",
        }
    }

    fn label(&self) -> &'static str {
        match self.0 {
            Kind::Ikev2 => "protocol-ikev2",
            Kind::L2tp => "protocol-l2tp",
            Kind::Sstp => "protocol-sstp",
            Kind::Pptp => "protocol-pptp",
        }
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        if let RawEntry::Usub { protocol, config } = raw {
            if protocol != self.id() {
                return None;
            }
            return Some(self.from_usub(config).map(|p| Parsed {
                name: None,
                data: serde_json::to_value(p).expect("serialisable"),
                notes: Vec::new(),
            }));
        }
        let RawEntry::ConfigText(t) = raw else {
            return None;
        };
        let e = pbk_entry(t)?;
        match kind_of(e.strategy) {
            Some(k) if k == self.0 => Some(Ok(self.parsed(e))),
            // automatic type: claimed once (by IKEv2) so the preview says why it was skipped
            None if self.0 == Kind::Ikev2 => Some(Err(ModuleError::Unsupported(
                "the entry's VPN type is automatic: add it manually with its type".into(),
            ))),
            _ => None,
        }
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let p = self.data(d)?;
        Ok(Endpoint {
            port: p.port(),
            host: p.host,
        })
    }

    /// RAS resolves the host itself (and tries its alternates).
    fn hosts(&self, _: &Value) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let p = self.data(d)?;
        Ok(format!("{}\0{}", p.username, p.password))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }

    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!(
            "{kind:?} export (no share format carries system VPN credentials yet)"
        )))
    }

    fn template(&self) -> Value {
        serde_json::to_value(Profile {
            kind: self.0,
            ..Default::default()
        })
        .expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let mut server = vec![
            Field::new(
                "/host",
                "field-address",
                FieldKind::Text {
                    pattern: None,
                    max_len: Some(253),
                },
            )
            .required(),
        ];
        if self.0 == Kind::Sstp {
            server.push(Field::new("/port", "field-port", FieldKind::port()).placeholder("ph-port-443"));
        }
        let mut user = Field::new("/username", "field-username", FieldKind::text()).required();
        let mut pass = Field::new("/password", "field-password", FieldKind::Secret).required();
        if self.0 == Kind::Ikev2 {
            user = user.when("/ikev2_auth", &["eap-mschapv2"]);
            pass = pass.when("/ikev2_auth", &["eap-mschapv2"]);
        }
        server.extend([user, pass]);
        let mut sections = vec![Section::new("server", "section-server", server)];
        match self.0 {
            Kind::Ikev2 => sections.push(Section::new(
                "ikev2",
                "section-ikev2",
                vec![
                    Field::new(
                        "/ikev2_auth",
                        "field-ikev2-auth",
                        FieldKind::Choice(vec![
                            choice("eap-mschapv2", "auth-eap-mschapv2"),
                            choice("psk", "auth-psk"),
                        ]),
                    ),
                    Field::new("/psk", "field-psk", FieldKind::Secret)
                        .required()
                        .when("/ikev2_auth", &["psk"]),
                    Field::new("/remote_id", "field-remote-id", FieldKind::text()),
                    Field::new("/local_id", "field-local-id", FieldKind::text()),
                ],
            )),
            Kind::L2tp => sections.extend([
                Section::new(
                    "l2tp",
                    "section-l2tp",
                    vec![Field::new("/psk", "field-psk", FieldKind::Secret).required()],
                ),
                Section::new(
                    "ppp",
                    "section-ppp",
                    vec![Field::new(
                        "/ppp_auth",
                        "field-ppp-auth",
                        FieldKind::Choice(vec![
                            choice("mschapv2", "auth-mschapv2"),
                            choice("chap", "auth-chap"),
                            choice("pap", "auth-pap"),
                        ]),
                    )
                    .hint("hint-ppp-auth")],
                )
                .page(),
            ]),
            // SSTP checks the certificate against the system store
            Kind::Sstp => {}
            // MS-CHAPv2 with 128-bit MPPE required: the only PPTP the OS stacks still offer, so nothing to choose
            Kind::Pptp => sections.push(
                Section::new(
                    "ppp",
                    "section-ppp",
                    vec![Field::new("/ppp_auth", "field-ppp-auth", FieldKind::Choice(vec![choice("mschapv2", "auth-mschapv2")]))
                        .hint("hint-pptp-fixed")],
                )
                .page(),
            ),
        }
        FormSchema { sections }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(p) = self.data(d) else {
            return vec![FieldIssue::new("", "error-data")];
        };
        let mut out = Vec::new();
        let host = p.host.trim();
        if host.is_empty() {
            out.push(FieldIssue::new("/host", "error-required"));
        } else if host.len() > 253
            || host.contains(['/', ' ', '@'])
            || host.chars().any(char::is_control)
        {
            out.push(FieldIssue::new("/host", "error-host"));
        }
        if p.port == Some(0) {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        // IKEv2 with a pre-shared key signs in with the key alone
        let ike_psk = p.kind == Kind::Ikev2 && p.ikev2_auth == Ikev2Auth::Psk;
        if !ike_psk && p.username.is_empty() {
            out.push(FieldIssue::new("/username", "error-required"));
        }
        if !ike_psk && p.password.is_empty() {
            out.push(FieldIssue::new("/password", "error-required"));
        }
        let psk_needed = match p.kind {
            Kind::L2tp => true,
            Kind::Ikev2 => p.ikev2_auth == Ikev2Auth::Psk,
            _ => false,
        };
        if psk_needed && p.psk.is_empty() {
            out.push(FieldIssue::new("/psk", "error-required"));
        }
        out
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::SystemVpn,
            traffic_modes: &[TrafficMode::Tun],
            latency: match self.0 {
                Kind::Sstp | Kind::Pptp => &[LatencyMethod::TcpConnect, LatencyMethod::Icmp],
                Kind::Ikev2 | Kind::L2tp => &[LatencyMethod::Icmp],
            },
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: false,
        }
    }

    /// Windows RAS phonebook defaults: `RedialAttempts=3`, `RedialSeconds=60`.
    fn reconnect(&self) -> foxy_module::Reconnect {
        foxy_module::Reconnect::Redial {
            attempts: Some(3),
            first_ms: 60_000,
            max_ms: 60_000,
        }
    }
    fn outbound(&self, d: &Value) -> Result<Outbound> {
        let p = self.data(d)?;
        Ok(Outbound::L3(L3Tunnel {
            engine: Engine::SystemVpn,
            config: serde_json::to_string(&p).expect("serialisable"),
            // assigned by the server at connect, like OpenVPN's
            addresses: Vec::new(),
            allowed_ips: vec!["0.0.0.0/0".into()],
            dns: Vec::new(),
            mtu: Some(MTU),
        }))
    }
}

#[cfg(test)]
mod tests;

impl SystemVpnModule {
    /// USUB `Ikev2`, `L2tp`, `Sstp`, `Pptp` into the OS profile. Options the OS stacks here can't take
    /// (certificates, proposals, MOBIKE, MPPE, several PPP methods) are refused by name.
    fn from_usub(&self, v: &Value) -> Result<Profile> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let refuse = |what: &str| ModuleError::Unsupported(format!("USUB option {what} (not supported by this app yet)"));
        let mut p = Profile { kind: self.0, host: c.need("address")?, ..Default::default() };
        p.username = c.str("username");
        p.password = c.str("password");
        match self.0 {
            Kind::Ikev2 => {
                p.remote_id = c.str("remote_id");
                p.local_id = c.str("local_id");
                p.ikev2_auth = match c.str("auth").as_str() {
                    "" | "IKEV2_AUTH_UNSPECIFIED" | "IKEV2_AUTH_EAP_MSCHAPV2" => Ikev2Auth::EapMschapv2,
                    "IKEV2_AUTH_PSK" => Ikev2Auth::Psk,
                    other => return Err(refuse(&format!("auth {other}"))),
                };
                p.psk = c.str("psk");
            }
            Kind::L2tp => p.psk = c.str("psk"),
            // kept even at 443: the editor shows the port the link carries
            Kind::Sstp => p.port = Some(c.port_or("port", 443)?),
            Kind::Pptp => {
                if c.port_or("port", 1723)? != 1723 {
                    return Err(refuse("port (the system PPTP client uses 1723)"));
                }
            }
        }
        if matches!(self.0, Kind::L2tp | Kind::Sstp | Kind::Pptp) {
            let auth = c.strs("ppp_auth");
            p.ppp_auth = match auth.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
                [] | ["mschapv2"] => PppAuth::Mschapv2,
                ["chap"] => PppAuth::Chap,
                ["pap"] => PppAuth::Pap,
                _ => return Err(refuse(&format!("ppp_auth {}", auth.join(",")))),
            };
        }
        c.finish()?;
        Ok(p)
    }
}
