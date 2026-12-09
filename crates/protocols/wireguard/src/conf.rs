//! wg-quick `.conf` (INI) reading and writing.

use foxy_module::{ModuleError, Result};

use crate::{Peer, WireGuard, list, split_endpoint};

/// AmneziaWG-only interface keys; a config with any of them belongs to the AmneziaWG module.
pub const AMNEZIA_KEYS: &[&str] = &[
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4",
    "i5",
];

/// `None` when the text isn't a plain WireGuard config.
pub fn parse(text: &str) -> Option<Result<WireGuard>> {
    parse_with(text, None)
}

/// As [`parse`]; with `amnezia`, AmneziaWG interface keys are collected (lower-cased) instead of
/// making the text "not mine".
pub fn parse_with(
    text: &str,
    mut amnezia: Option<&mut Vec<(String, String)>>,
) -> Option<Result<WireGuard>> {
    let mut section = "";
    let mut wg = WireGuard::default();
    let mut seen_interface = false;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = match line.to_ascii_lowercase().as_str() {
                "[interface]" => {
                    seen_interface = true;
                    "interface"
                }
                "[peer]" => {
                    wg.peers.push(Peer::default());
                    "peer"
                }
                // another INI file (a rasphone.pbk entry): not ours
                _ if !seen_interface && wg.peers.is_empty() => return None,
                _ => {
                    return Some(Err(ModuleError::invalid(
                        "conf",
                        format!("line {}: unknown section", n + 1),
                    )));
                }
            };
            continue;
        }
        if section.is_empty() {
            return None; // text before any section: not a wg-quick file
        }
        let Some((k, v)) = line.split_once('=') else {
            return Some(Err(ModuleError::invalid(
                "conf",
                format!("line {}: expected key = value", n + 1),
            )));
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if section == "interface" && AMNEZIA_KEYS.contains(&k.as_str()) {
            amnezia.as_deref_mut()?.push((k, v.to_string()));
            continue;
        }
        let r: Result<()> = (|| {
            match (section, k.as_str()) {
                ("interface", "privatekey") => wg.private_key = v.into(),
                ("interface", "address") => wg.addresses.extend(list(v)),
                ("interface", "dns") => wg.dns.extend(list(v)),
                ("interface", "mtu") => {
                    wg.mtu = Some(v.parse().map_err(|_| ModuleError::invalid("mtu", v))?)
                }
                ("peer", key) => {
                    let p = wg.peers.last_mut().expect("in a peer section");
                    match key {
                        "publickey" => p.public_key = v.into(),
                        "presharedkey" => p.preshared_key = v.into(),
                        "allowedips" => p.allowed_ips.extend(list(v)),
                        "endpoint" => (p.host, p.port) = split_endpoint(v)?,
                        "persistentkeepalive" if v != "off" => {
                            p.keepalive = Some(
                                v.parse()
                                    .map_err(|_| ModuleError::invalid("keepalive", v))?,
                            )
                        }
                        _ => {} // unknown keys are a no-op (protocols.md)
                    }
                }
                _ => {}
            }
            Ok(())
        })();
        if let Err(e) = r {
            return Some(Err(e));
        }
    }
    if !seen_interface {
        return None;
    }
    Some(Ok(wg))
}

pub fn write(w: &WireGuard) -> String {
    let mut out = format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}\n",
        w.private_key,
        w.addresses.join(", ")
    );
    if !w.dns.is_empty() {
        out += &format!("DNS = {}\n", w.dns.join(", "));
    }
    if let Some(m) = w.mtu {
        out += &format!("MTU = {m}\n");
    }
    for p in &w.peers {
        out += &format!("\n[Peer]\nPublicKey = {}\n", p.public_key);
        if !p.preshared_key.is_empty() {
            out += &format!("PresharedKey = {}\n", p.preshared_key);
        }
        out += &format!("AllowedIPs = {}\n", p.allowed_ips.join(", "));
        let host = if p.host.contains(':') {
            format!("[{}]", p.host)
        } else {
            p.host.clone()
        };
        out += &format!("Endpoint = {host}:{}\n", p.port);
        if let Some(k) = p.keepalive {
            out += &format!("PersistentKeepalive = {k}\n");
        }
    }
    out
}
