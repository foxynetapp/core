//! AmneziaWG: a WireGuard document plus the obfuscation parameters (`Jc/Jmin/Jmax`, `S1-S4`, `H1-H4`, `I1-I5`).
//! Entries come as AmneziaWG `.conf` text (any of those keys present). It runs on `Engine::AmneziaWg`
//! (userspace amneziawg-go on desktop), from a generated `.conf`.

use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, L3Tunnel,
    LatencyMethod, ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result,
    Section, TrafficMode,
};
use foxy_wireguard::{WireGuard, WireGuardModule, conf};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The module's data document (schema version 1): WireGuard's fields plus the obfuscation, unset ones absent.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct AmneziaWg {
    #[serde(flatten)]
    pub wg: WireGuard,
    #[serde(default)]
    pub obfuscation: Obfuscation,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Obfuscation {
    /// Junk packet count, min and max size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jc: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jmin: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jmax: Option<u16>,
    /// Padding of init, response, cookie and transport messages (S3/S4 are AmneziaWG 1.5+).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s1: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s2: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s4: Option<u16>,
    /// Message type headers: a u32, or a `low-high` range (AmneziaWG 2.0).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub h1: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub h2: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub h3: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub h4: String,
    /// Custom signature packets (CPS tag strings like `<b 0x...><r 16>`), AmneziaWG 1.5+.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i1: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i2: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i3: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i5: String,
}

/// Largest junk packet (AmneziaWG's own limit).
const JUNK_MAX: u16 = 1280;

impl Obfuscation {
    fn set(&mut self, k: &str, v: &str) -> Result<()> {
        let num = || {
            v.parse::<u16>()
                .map(Some)
                .map_err(|_| ModuleError::invalid(k, "expected a number"))
        };
        match k {
            "jc" => self.jc = num()?,
            "jmin" => self.jmin = num()?,
            "jmax" => self.jmax = num()?,
            "s1" => self.s1 = num()?,
            "s2" => self.s2 = num()?,
            "s3" => self.s3 = num()?,
            "s4" => self.s4 = num()?,
            "h1" => self.h1 = v.into(),
            "h2" => self.h2 = v.into(),
            "h3" => self.h3 = v.into(),
            "h4" => self.h4 = v.into(),
            "i1" => self.i1 = v.into(),
            "i2" => self.i2 = v.into(),
            "i3" => self.i3 = v.into(),
            "i4" => self.i4 = v.into(),
            "i5" => self.i5 = v.into(),
            _ => {}
        }
        Ok(())
    }

    /// `Key = value` lines in AmneziaWG's order, unset ones left out.
    fn lines(&self) -> String {
        let mut out = String::new();
        let nums = [
            ("Jc", self.jc),
            ("Jmin", self.jmin),
            ("Jmax", self.jmax),
            ("S1", self.s1),
            ("S2", self.s2),
            ("S3", self.s3),
            ("S4", self.s4),
        ];
        for (k, v) in nums {
            if let Some(v) = v {
                out += &format!("{k} = {v}\n");
            }
        }
        let strs = [
            ("H1", &self.h1),
            ("H2", &self.h2),
            ("H3", &self.h3),
            ("H4", &self.h4),
            ("I1", &self.i1),
            ("I2", &self.i2),
            ("I3", &self.i3),
            ("I4", &self.i4),
            ("I5", &self.i5),
        ];
        for (k, v) in strs {
            if !v.is_empty() {
                out += &format!("{k} = {v}\n");
            }
        }
        out
    }

    fn validate(&self) -> Vec<FieldIssue> {
        let mut out = Vec::new();
        if self.jc.is_some_and(|j| j > 128) {
            out.push(FieldIssue::new("/obfuscation/jc", "error-range"));
        }
        for (key, v, max) in [
            ("/obfuscation/s1", self.s1, 1132),
            ("/obfuscation/s2", self.s2, 1188),
            ("/obfuscation/s3", self.s3, 1132),
            ("/obfuscation/s4", self.s4, 1132),
        ] {
            if v.is_some_and(|v| v > max) {
                out.push(FieldIssue::new(key, "error-range"));
            }
        }
        for (key, v) in [
            ("/obfuscation/jmin", self.jmin),
            ("/obfuscation/jmax", self.jmax),
        ] {
            if v.is_some_and(|v| v > JUNK_MAX) {
                out.push(FieldIssue::new(key, "error-range"));
            }
        }
        if let (Some(lo), Some(hi)) = (self.jmin, self.jmax)
            && lo > hi
        {
            out.push(FieldIssue::new("/obfuscation/jmax", "error-awg-junk"));
        }
        // init and response messages would have the same size, which the protocol forbids
        if let (Some(s1), Some(s2)) = (self.s1, self.s2)
            && u32::from(s1) + 56 == u32::from(s2)
        {
            out.push(FieldIssue::new("/obfuscation/s2", "error-awg-padding"));
        }
        let headers = [
            ("/obfuscation/h1", &self.h1),
            ("/obfuscation/h2", &self.h2),
            ("/obfuscation/h3", &self.h3),
            ("/obfuscation/h4", &self.h4),
        ];
        // written verbatim into the engine's .conf: a line break would add directives
        for (key, v) in [
            ("/obfuscation/i1", &self.i1),
            ("/obfuscation/i2", &self.i2),
            ("/obfuscation/i3", &self.i3),
            ("/obfuscation/i4", &self.i4),
            ("/obfuscation/i5", &self.i5),
        ] {
            if v.chars().any(char::is_control) {
                out.push(FieldIssue::new(key, "error-awg-signature"));
            }
        }
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for (key, h) in headers {
            if h.is_empty() {
                continue;
            }
            match header_range(h) {
                Some(r) if ranges.iter().any(|o| r.0 <= o.1 && o.0 <= r.1) => {
                    out.push(FieldIssue::new(key, "error-awg-header-overlap"))
                }
                Some(r) => ranges.push(r),
                None => out.push(FieldIssue::new(key, "error-awg-header")),
            }
        }
        out
    }
}

/// `123` or `100-200` (inclusive).
fn header_range(h: &str) -> Option<(u32, u32)> {
    let (lo, hi) = h.split_once('-').unwrap_or((h, h));
    let (lo, hi) = (lo.trim().parse().ok()?, hi.trim().parse().ok()?);
    (lo <= hi).then_some((lo, hi))
}

fn data(v: &Value) -> Result<AmneziaWg> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

/// The AmneziaWG `.conf`: the WireGuard file with the obfuscation lines at the end of `[Interface]`.
pub fn to_conf(d: &Value) -> Result<String> {
    Ok(write(&data(d)?))
}

fn write(a: &AmneziaWg) -> String {
    let wg = conf::write(&a.wg);
    let at = wg.find("\n[Peer]").unwrap_or(wg.len());
    format!("{}{}{}", &wg[..at], a.obfuscation.lines(), &wg[at..])
}

fn parse_conf(text: &str) -> Option<Result<AmneziaWg>> {
    let mut keys = Vec::new();
    let wg = match conf::parse_with(text, Some(&mut keys))? {
        Ok(wg) => wg,
        Err(e) => return Some(Err(e)),
    };
    if keys.is_empty() {
        return None; // plain WireGuard
    }
    let mut obfuscation = Obfuscation::default();
    for (k, v) in &keys {
        if let Err(e) = obfuscation.set(k, v) {
            return Some(Err(e));
        }
    }
    Some(Ok(AmneziaWg { wg, obfuscation }))
}

pub struct AmneziaWgModule;

impl ProtocolModule for AmneziaWgModule {
    fn id(&self) -> &'static str {
        "amneziawg"
    }

    fn label(&self) -> &'static str {
        "protocol-amneziawg"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        if let RawEntry::Usub { protocol: "amneziawg", config } = raw {
            return Some(from_usub(config).map(|a| Parsed {
                name: None,
                data: serde_json::to_value(a).expect("serialisable"),
                notes: Vec::new(),
            }));
        }
        let RawEntry::ConfigText(t) = raw else {
            return None;
        };
        Some(parse_conf(t)?.map(|a| Parsed {
            name: None,
            data: serde_json::to_value(a).expect("serialisable"),
            notes: Vec::new(),
        }))
    }

    fn hosts(&self, d: &Value) -> Result<Vec<String>> {
        Ok(data(d)?.wg.peers.into_iter().map(|p| p.host).collect())
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let a = data(d)?;
        let p =
            a.wg.peers
                .first()
                .ok_or_else(|| ModuleError::invalid("peers", "no peer"))?;
        Ok(Endpoint {
            host: p.host.clone(),
            port: p.port,
        })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        Ok(data(d)?.wg.private_key)
    }

    fn exports(&self) -> &'static [ExportKind] {
        // AmneziaWG has no share link; Amnezia's vpn:// keys aren't written (no spec)
        &[ExportKind::File]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        if kind != ExportKind::File {
            return Err(ModuleError::Unsupported(format!("{kind:?} export")));
        }
        // the WireGuard module's file naming, with our text
        let mut e = WireGuardModule.export(kind, d, name)?;
        e.text = to_conf(d)?;
        if e.file_name.as_deref() == Some("wireguard.conf") {
            e.file_name = Some("amneziawg.conf".into());
        }
        Ok(e)
    }

    fn template(&self) -> Value {
        WireGuardModule.template()
    }

    fn form(&self) -> FormSchema {
        let num = |min, max| FieldKind::Integer { min, max };
        let cps = || FieldKind::Text {
            pattern: None,
            max_len: Some(4096),
        };
        let header = || FieldKind::Text {
            pattern: Some("^[0-9]+(-[0-9]+)?$"),
            max_len: Some(21),
        };
        let mut f = WireGuardModule.form();
        f.sections.push(Section::new(
            "obfuscation",
            "section-awg-obfuscation",
            vec![
                Field::new("/obfuscation/jc", "field-awg-jc", num(0, 128)),
                Field::new("/obfuscation/jmin", "field-awg-jmin", num(0, 1280)),
                Field::new("/obfuscation/jmax", "field-awg-jmax", num(0, 1280)),
                Field::new("/obfuscation/s1", "field-awg-s1", num(0, 1132)),
                Field::new("/obfuscation/s2", "field-awg-s2", num(0, 1188)),
                Field::new("/obfuscation/s3", "field-awg-s3", num(0, 1132)),
                Field::new("/obfuscation/s4", "field-awg-s4", num(0, 1132)),
                Field::new("/obfuscation/h1", "field-awg-h1", header()),
                Field::new("/obfuscation/h2", "field-awg-h2", header()),
                Field::new("/obfuscation/h3", "field-awg-h3", header()),
                Field::new("/obfuscation/h4", "field-awg-h4", header()),
                Field::new("/obfuscation/i1", "field-awg-i1", cps()),
                Field::new("/obfuscation/i2", "field-awg-i2", cps()),
                Field::new("/obfuscation/i3", "field-awg-i3", cps()),
                Field::new("/obfuscation/i4", "field-awg-i4", cps()),
                Field::new("/obfuscation/i5", "field-awg-i5", cps()),
            ],
        ));
        f
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        match data(d) {
            Ok(a) => {
                let mut out = a.wg.validate();
                out.extend(a.obfuscation.validate());
                out
            }
            Err(_) => vec![FieldIssue::new("", "error-data")],
        }
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::AmneziaWg,
            traffic_modes: &[TrafficMode::Tun],
            latency: &[LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        let a = data(d)?;
        let mut allowed: Vec<String> = Vec::new();
        for ip in a.wg.peers.iter().flat_map(|p| &p.allowed_ips) {
            if !allowed.contains(ip) {
                allowed.push(ip.clone());
            }
        }
        Ok(Outbound::L3(L3Tunnel {
            engine: Engine::AmneziaWg,
            config: write(&a),
            addresses: a.wg.addresses.clone(),
            allowed_ips: allowed,
            dns: a.wg.dns.clone(),
            mtu: a.wg.mtu,
        }))
    }
}

#[cfg(test)]
mod tests;

/// USUB `AmneziaWg`: a `wireguard` message plus the obfuscation values (0 / empty = off).
fn from_usub(v: &Value) -> Result<AmneziaWg> {
    let mut c = foxy_module::usub::Cfg::new(v);
    let mut w = c.msg("wireguard").ok_or_else(|| ModuleError::invalid("wireguard", "required"))?;
    let wg = WireGuard::from_usub(&mut w)?;
    w.finish()?;
    let mut n = |k: &str| -> Result<Option<u16>> {
        match c.u64(k) {
            0 => Ok(None),
            v => u16::try_from(v).map(Some).map_err(|_| ModuleError::invalid(k, "out of range")),
        }
    };
    let (jc, jmin, jmax, s1, s2, s3, s4) = (n("jc")?, n("jmin")?, n("jmax")?, n("s1")?, n("s2")?, n("s3")?, n("s4")?);
    let i = c.strs("i");
    if i.len() > 5 {
        return Err(ModuleError::invalid("i", "at most 5 signature packets"));
    }
    let at = |k: usize| i.get(k).cloned().unwrap_or_default();
    let o = Obfuscation {
        jc, jmin, jmax, s1, s2, s3, s4,
        h1: c.str("h1"),
        h2: c.str("h2"),
        h3: c.str("h3"),
        h4: c.str("h4"),
        i1: at(0),
        i2: at(1),
        i3: at(2),
        i4: at(3),
        i5: at(4),
    };
    c.finish()?;
    Ok(AmneziaWg { wg, obfuscation: o })
}
