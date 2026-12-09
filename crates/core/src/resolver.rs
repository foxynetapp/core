//! Server-host resolution for the runner ([`crate::settings::ServerResolver`]).
//!
//! The runner resolves every plan host at Start and after every engine stop (never through a tunnel), with
//! [`RESOLVE_TIMEOUT_MS`] for the whole plan, and fills [`crate::plan::Slots::server_ips`]. With `Encrypted` it
//! POSTs [`doh_query`] bodies to the DoH url (`content-type` and `accept: application/dns-message`) and reads the
//! answers with [`doh_answers`]; any failure falls back to the system resolver and sets `server_dns_fell_back`.
//! Core then pins the addresses in every engine config (Xray `dns.hosts`, sing-box `hosts` resolver, WireGuard
//! `Endpoint`, OpenVPN `remote`).

use std::net::IpAddr;

use crate::plan::ConnectPlan;
use crate::registry;

/// The cap on resolving all of a plan's hosts (in parallel).
pub const RESOLVE_TIMEOUT_MS: u32 = 3_000;
/// The DoH share of it: a blackholed resolver leaves the system resolver time to answer.
pub const DOH_TIMEOUT_MS: u32 = 1_500;
pub const DOH_CONTENT_TYPE: &str = "application/dns-message";

/// Host names (not IP literals) of every server in the plan, deduplicated, in plan order.
pub fn plan_hosts(plan: &ConnectPlan) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in &plan.servers {
        // only the chain's last hop is dialled here: resolving inner hosts would leak them to local DNS
        let (protocol, data) = s.dialed();
        let Some(m) = registry::module(protocol) else { continue };
        for h in m.hosts(&data.value).unwrap_or_default() {
            if h.parse::<IpAddr>().is_err() && !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// An RFC 8484 DNS query (id 0, recursion desired) for `name`: A, or AAAA when `ipv6`. `None` for a name that
/// isn't a valid ASCII DNS name.
pub fn doh_query(name: &str, ipv6: bool) -> Option<Vec<u8>> {
    if !name.is_ascii() {
        return None; // no punycode here: the system resolver handles IDNs
    }
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    if q.len() > 12 + 254 {
        return None;
    }
    q.push(0);
    q.extend_from_slice(&[0, if ipv6 { 28 } else { 1 }, 0, 1]);
    Some(q)
}

/// The A and AAAA records of a DNS response, in answer order. `None` for a malformed response or an error rcode.
// Limitation: takes every A/AAAA in the answer section without checking owner names against the CNAME chain; fine for
// one question per message.
pub fn doh_answers(msg: &[u8]) -> Option<Vec<IpAddr>> {
    let u16_at = |i: usize| Some(u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]));
    if msg.len() < 12 || msg[2] & 0x80 == 0 || msg[3] & 0x0f != 0 {
        return None;
    }
    let (qd, an) = (u16_at(4)?, u16_at(6)?);
    let skip_name = |mut i: usize| -> Option<usize> {
        loop {
            let len = *msg.get(i)?;
            match len {
                0 => return Some(i + 1),
                l if l & 0xc0 == 0xc0 => return Some(i + 2),
                l => i += 1 + l as usize,
            }
        }
    };
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(i)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(i)?;
        let (kind, len) = (u16_at(i)?, u16_at(i + 8)? as usize);
        let data = msg.get(i + 10..i + 10 + len)?;
        match (kind, len) {
            (1, 4) => out.push(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            (28, 16) => out.push(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => {}
        }
        i += 10 + len;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_and_answer_round_trip() {
        let q = doh_query("vpn.example.com", false).unwrap();
        assert_eq!(&q[12..17], b"\x03vpn\x07");
        assert_eq!(&q[q.len() - 4..], &[0, 1, 0, 1]);
        assert!(doh_query("a..b", false).is_none());
        assert!(doh_query("وی‌پی‌ان.example", false).is_none());
        assert!(doh_query(&"a".repeat(64), true).is_none());
        // the response: header (QR, 1 question, 2 answers), the question, a CNAME and an A via compression pointers
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2;
        r.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
        assert_eq!(doh_answers(&r).unwrap(), vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
        r[3] = 0x83; // NXDOMAIN
        assert!(doh_answers(&r).is_none());
        assert!(doh_answers(&r[..20]).is_none());
    }
}
