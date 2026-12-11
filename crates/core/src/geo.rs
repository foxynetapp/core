//! Geo files, pure bytes in / bytes out: Xray `geoip.dat` / `geosite.dat` (protobuf) and sing-box `.srs`.

mod srs;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub use srs::SrsRule;

use crate::assets::GeoKind;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GeoError {
    #[error("malformed geo file: {0}")]
    Malformed(&'static str),
    #[error("tag {0} not in file")]
    NoTag(String),
}

pub type Result<T> = std::result::Result<T, GeoError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoIp {
    pub code: String,
    pub cidrs: Vec<(IpAddr, u8)>,
    pub reverse: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainKind {
    /// Substring.
    Plain,
    Regex,
    /// The domain and its subdomains.
    Domain,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoDomain {
    pub kind: DomainKind,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoSite {
    pub code: String,
    pub domains: Vec<GeoDomain>,
}

// ---- protobuf wire format (only what the geo lists use) ----

struct Reader<'a> {
    b: &'a [u8],
}

enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = self
                .b
                .split_first()
                .ok_or(GeoError::Malformed("truncated varint"))?;
            self.b = rest;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(GeoError::Malformed("varint too long"))
    }

    fn next(&mut self) -> Result<Option<(u64, Field<'a>)>> {
        if self.b.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = match key & 7 {
            0 => Field::Varint(self.varint()?),
            2 => {
                let n =
                    usize::try_from(self.varint()?).map_err(|_| GeoError::Malformed("length"))?;
                if n > self.b.len() {
                    return Err(GeoError::Malformed("truncated field"));
                }
                let (v, rest) = self.b.split_at(n);
                self.b = rest;
                Field::Bytes(v)
            }
            1 | 5 => {
                let n = if key & 7 == 1 { 8 } else { 4 };
                self.b = self
                    .b
                    .get(n..)
                    .ok_or(GeoError::Malformed("truncated fixed"))?;
                Field::Fixed
            }
            _ => return Err(GeoError::Malformed("wire type")),
        };
        Ok(Some((key >> 3, field)))
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_bytes(out: &mut Vec<u8>, field: u64, b: &[u8]) {
    put_varint(out, field << 3 | 2);
    put_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn put_uint(out: &mut Vec<u8>, field: u64, v: u64) {
    put_varint(out, field << 3);
    put_varint(out, v);
}

fn text(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| GeoError::Malformed("utf-8"))
}

/// Each top-level entry of a list (field 1), with its `country_code` (field 1 inside).
fn entries(bytes: &[u8]) -> Result<Vec<(String, &[u8])>> {
    let mut r = Reader { b: bytes };
    let mut out = Vec::new();
    while let Some((n, f)) = r.next()? {
        if let (1, Field::Bytes(entry)) = (n, f) {
            let mut e = Reader { b: entry };
            let mut code = String::new();
            while let Some((n, f)) = e.next()? {
                if let (1, Field::Bytes(c)) = (n, f) {
                    code = text(c)?.to_ascii_lowercase();
                }
            }
            out.push((code, entry));
        }
    }
    Ok(out)
}

/// The tags (country codes) in a `.dat` file, lower case.
/// Converts one tag of `dat` to a `.srs` and the record to register for it (with its ranges for GeoIp). Write the
/// bytes to `<asset dir>/<record.asset.file_name()>`.
pub fn srs_record(dat: &[u8], kind: GeoKind, tag: &str) -> Result<(crate::assets::AssetRecord, Vec<u8>)> {
    use crate::assets::{AssetFormat, AssetRecord, AssetRef, AssetRole, sha256_hex};
    let srs = dat_to_srs(dat, kind, tag)?;
    let cidrs = match kind {
        GeoKind::GeoIp => decode_geoip(dat, tag)?.cidrs.iter().map(|(ip, p)| format!("{ip}/{p}")).collect(),
        GeoKind::GeoSite => Vec::new(),
    };
    let record = AssetRecord {
        asset: AssetRef::of(&srs, AssetFormat::Srs),
        role: AssetRole::Srs { kind, tag: tag.into(), source: sha256_hex(dat) },
        url: None,
        etag: None,
        size: srs.len() as u64,
        fetched_at: None,
        updated_at: None,
        tags: vec![tag.into()],
        cidrs,
    };
    Ok((record, srs))
}

pub fn dat_tags(bytes: &[u8]) -> Result<Vec<String>> {
    Ok(entries(bytes)?.into_iter().map(|(c, _)| c).collect())
}

pub fn decode_geoip(bytes: &[u8], tag: &str) -> Result<GeoIp> {
    let (code, entry) = entries(bytes)?
        .into_iter()
        .find(|(c, _)| c == tag)
        .ok_or_else(|| GeoError::NoTag(tag.into()))?;
    let mut g = GeoIp {
        code,
        cidrs: Vec::new(),
        reverse: false,
    };
    let mut r = Reader { b: entry };
    while let Some((n, f)) = r.next()? {
        match (n, f) {
            (2, Field::Bytes(cidr)) => {
                let (mut ip, mut prefix) = (None, 0u8);
                let mut c = Reader { b: cidr };
                while let Some((n, f)) = c.next()? {
                    match (n, f) {
                        (1, Field::Bytes(b)) => {
                            ip = match b.len() {
                                4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).expect("len 4"))),
                                16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).expect("len 16"))),
                                _ => return Err(GeoError::Malformed("ip length")),
                            }
                        }
                        (2, Field::Varint(p)) => {
                            prefix = u8::try_from(p).map_err(|_| GeoError::Malformed("prefix"))?
                        }
                        _ => {}
                    }
                }
                g.cidrs
                    .push((ip.ok_or(GeoError::Malformed("cidr without ip"))?, prefix));
            }
            (3, Field::Varint(v)) => g.reverse = v != 0,
            _ => {}
        }
    }
    Ok(g)
}

pub fn decode_geosite(bytes: &[u8], tag: &str) -> Result<GeoSite> {
    let (code, entry) = entries(bytes)?
        .into_iter()
        .find(|(c, _)| c == tag)
        .ok_or_else(|| GeoError::NoTag(tag.into()))?;
    let mut g = GeoSite {
        code,
        domains: Vec::new(),
    };
    let mut r = Reader { b: entry };
    while let Some((n, f)) = r.next()? {
        if let (2, Field::Bytes(d)) = (n, f) {
            let (mut kind, mut value) = (DomainKind::Plain, String::new());
            let mut dr = Reader { b: d };
            while let Some((n, f)) = dr.next()? {
                match (n, f) {
                    (1, Field::Varint(k)) => {
                        kind = match k {
                            0 => DomainKind::Plain,
                            1 => DomainKind::Regex,
                            2 => DomainKind::Domain,
                            3 => DomainKind::Full,
                            _ => return Err(GeoError::Malformed("domain type")),
                        }
                    }
                    (2, Field::Bytes(v)) => value = text(v)?,
                    _ => {} // attributes (@ads…) aren't used
                }
            }
            g.domains.push(GeoDomain { kind, value });
        }
    }
    Ok(g)
}

pub fn encode_geoip(list: &[GeoIp]) -> Vec<u8> {
    let mut out = Vec::new();
    for g in list {
        let mut e = Vec::new();
        put_bytes(&mut e, 1, g.code.to_ascii_uppercase().as_bytes());
        for (ip, prefix) in &g.cidrs {
            let mut c = Vec::new();
            match ip {
                IpAddr::V4(v4) => put_bytes(&mut c, 1, &v4.octets()),
                IpAddr::V6(v6) => put_bytes(&mut c, 1, &v6.octets()),
            }
            put_uint(&mut c, 2, u64::from(*prefix));
            put_bytes(&mut e, 2, &c);
        }
        if g.reverse {
            put_uint(&mut e, 3, 1);
        }
        put_bytes(&mut out, 1, &e);
    }
    out
}

pub fn encode_geosite(list: &[GeoSite]) -> Vec<u8> {
    let mut out = Vec::new();
    for g in list {
        let mut e = Vec::new();
        put_bytes(&mut e, 1, g.code.to_ascii_uppercase().as_bytes());
        for d in &g.domains {
            let mut de = Vec::new();
            put_uint(&mut de, 1, d.kind as u64);
            put_bytes(&mut de, 2, d.value.as_bytes());
            put_bytes(&mut e, 2, &de);
        }
        put_bytes(&mut out, 1, &e);
    }
    out
}

/// Parses a sing-box rule set (the items geo lists use).
pub fn read_srs(bytes: &[u8]) -> Result<Vec<SrsRule>> {
    srs::read(bytes)
}

/// One tag of a `.dat` as a sing-box binary rule set.
pub fn dat_to_srs(dat: &[u8], kind: GeoKind, tag: &str) -> Result<Vec<u8>> {
    let rule = match kind {
        GeoKind::GeoIp => {
            let g = decode_geoip(dat, tag)?;
            SrsRule {
                ip_cidr: g.cidrs,
                invert: g.reverse,
                ..Default::default()
            }
        }
        GeoKind::GeoSite => {
            let mut r = SrsRule::default();
            for d in decode_geosite(dat, tag)?.domains {
                match d.kind {
                    DomainKind::Domain => r.domain_suffix.push(d.value),
                    DomainKind::Full => r.domain.push(d.value),
                    DomainKind::Plain => r.domain_keyword.push(d.value),
                    DomainKind::Regex => r.domain_regex.push(d.value),
                }
            }
            r
        }
    };
    Ok(srs::write(&[rule]))
}

/// A sing-box rule set as a one-tag `.dat`, for Xray (`ext:<sha>.dat:<tag>`). Rules are OR-ed; rules that mix
/// domains with IPs or are inverted can't be expressed in a geo list and are refused.
pub fn srs_to_dat(srs_bytes: &[u8], kind: GeoKind, tag: &str) -> Result<Vec<u8>> {
    let rules = srs::read(srs_bytes)?;
    let mut domains = Vec::new();
    let mut cidrs = Vec::new();
    for r in rules {
        let has_domains = !(r.domain.is_empty()
            && r.domain_suffix.is_empty()
            && r.domain_keyword.is_empty()
            && r.domain_regex.is_empty());
        if r.invert || (has_domains && !r.ip_cidr.is_empty()) {
            return Err(GeoError::Malformed(
                "rule set uses AND/invert, which a geo list can't express",
            ));
        }
        let suffix = r
            .domain_suffix
            .into_iter()
            .map(|d| d.trim_start_matches('.').to_string());
        domains.extend(suffix.map(|value| GeoDomain {
            kind: DomainKind::Domain,
            value,
        }));
        domains.extend(r.domain.into_iter().map(|value| GeoDomain {
            kind: DomainKind::Full,
            value,
        }));
        domains.extend(r.domain_keyword.into_iter().map(|value| GeoDomain {
            kind: DomainKind::Plain,
            value,
        }));
        domains.extend(r.domain_regex.into_iter().map(|value| GeoDomain {
            kind: DomainKind::Regex,
            value,
        }));
        cidrs.extend(r.ip_cidr);
    }
    Ok(match kind {
        GeoKind::GeoIp => encode_geoip(&[GeoIp {
            code: tag.into(),
            cidrs,
            reverse: false,
        }]),
        GeoKind::GeoSite => encode_geosite(&[GeoSite {
            code: tag.into(),
            domains,
        }]),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample_geoip() -> Vec<GeoIp> {
        vec![
            GeoIp {
                code: "ir".into(),
                cidrs: vec![
                    ("2.144.0.0".parse().unwrap(), 14),
                    ("2a01:5ec0::".parse().unwrap(), 29),
                ],
                reverse: false,
            },
            GeoIp {
                code: "private".into(),
                cidrs: vec![("10.0.0.0".parse().unwrap(), 8)],
                reverse: false,
            },
        ]
    }

    #[test]
    fn geoip_round_trip() {
        let bytes = encode_geoip(&sample_geoip());
        assert_eq!(dat_tags(&bytes).unwrap(), vec!["ir", "private"]);
        assert_eq!(decode_geoip(&bytes, "ir").unwrap(), sample_geoip()[0]);
        assert_eq!(
            decode_geoip(&bytes, "cn"),
            Err(GeoError::NoTag("cn".into()))
        );
    }

    #[test]
    fn geosite_round_trip() {
        let list = vec![GeoSite {
            code: "category-ir".into(),
            domains: vec![
                GeoDomain {
                    kind: DomainKind::Domain,
                    value: "ir".into(),
                },
                GeoDomain {
                    kind: DomainKind::Full,
                    value: "a.example".into(),
                },
                GeoDomain {
                    kind: DomainKind::Regex,
                    value: "^x$".into(),
                },
            ],
        }];
        let bytes = encode_geosite(&list);
        assert_eq!(decode_geosite(&bytes, "category-ir").unwrap(), list[0]);
    }

    #[test]
    fn srs_round_trip() {
        let ip = encode_geoip(&sample_geoip());
        let srs_ir = dat_to_srs(&ip, GeoKind::GeoIp, "ir").unwrap();
        assert_eq!(&srs_ir[..4], b"SRS");
        let back = srs::read(&srs_ir).unwrap();
        assert_eq!(back[0].ip_cidr, sample_geoip()[0].cidrs);
        let dat = srs_to_dat(&srs_ir, GeoKind::GeoIp, "ir").unwrap();
        assert_eq!(decode_geoip(&dat, "ir").unwrap(), sample_geoip()[0]);

        let site = encode_geosite(&[GeoSite {
            code: "x".into(),
            domains: vec![
                GeoDomain {
                    kind: DomainKind::Domain,
                    value: "example.ir".into(),
                },
                GeoDomain {
                    kind: DomainKind::Domain,
                    value: "b.ir".into(),
                },
                GeoDomain {
                    kind: DomainKind::Full,
                    value: "full.example".into(),
                },
                GeoDomain {
                    kind: DomainKind::Plain,
                    value: "kw".into(),
                },
            ],
        }]);
        let r = &srs::read(&dat_to_srs(&site, GeoKind::GeoSite, "x").unwrap()).unwrap()[0];
        let mut suffix = r.domain_suffix.clone();
        suffix.sort();
        assert_eq!(suffix, vec!["b.ir", "example.ir"]);
        assert_eq!(r.domain, vec!["full.example"]);
        assert_eq!(r.domain_keyword, vec!["kw"]);
    }

    #[test]
    fn ranges_merge_and_split() {
        let cidrs = vec![
            ("10.0.0.0".parse().unwrap(), 9),
            ("10.128.0.0".parse().unwrap(), 9),
            ("::".parse().unwrap(), 0),
        ];
        let r = &srs::read(&srs::write(&[SrsRule {
            ip_cidr: cidrs,
            ..Default::default()
        }]))
        .unwrap()[0];
        assert_eq!(
            r.ip_cidr,
            vec![("10.0.0.0".parse().unwrap(), 8), ("::".parse().unwrap(), 0)]
        );
    }

    #[test]
    fn truncated_is_malformed() {
        let bytes = encode_geoip(&sample_geoip());
        assert!(dat_tags(&bytes[..bytes.len() - 3]).is_err());
    }
}
