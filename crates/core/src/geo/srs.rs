//! sing-box binary rule sets (`.srs`), ported from sing-box 1.14.5 `common/srs` and sing `common/domain`.
//!
//! Only the items geo lists need: domain / domain_suffix (one succinct-trie matcher), domain_keyword,
//! domain_regex and ip_cidr. Reading other items fails rather than dropping them.

use std::io::{Read, Write};
use std::net::IpAddr;

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

use super::{GeoError, Result};

const MAGIC: &[u8; 3] = b"SRS";
/// Rule-set version 2: suffixes use the root label (sing-box 1.10+); everything we write exists since version 1.
const VERSION: u8 = 2;
const MAX_VERSION: u8 = 5;

const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_FINAL: u8 = 0xFF;

const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';

/// One headless default rule; non-empty item groups are AND-ed, values within a group OR-ed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SrsRule {
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
    /// Normalised to sorted, merged ranges on write.
    pub ip_cidr: Vec<(IpAddr, u8)>,
    pub invert: bool,
}

// ---- writing ----

fn uvarint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn strings(out: &mut Vec<u8>, item: u8, values: &[String]) {
    out.push(item);
    uvarint(out, values.len() as u64);
    for s in values {
        uvarint(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }
}

fn reverse(s: &str) -> String {
    s.chars().rev().collect()
}

/// The keys of sing's `domain.NewMatcher` (non-legacy).
fn matcher_keys(domain: &[String], suffix: &[String]) -> Vec<Vec<u8>> {
    let mut keys: Vec<String> = Vec::new();
    for d in suffix {
        if d.starts_with('.') {
            keys.push(reverse(&format!("{}{d}", PREFIX_LABEL as char)));
        } else {
            keys.push(reverse(&format!("{}{d}", ROOT_LABEL as char)));
        }
    }
    keys.extend(domain.iter().map(|d| reverse(d)));
    let mut keys: Vec<Vec<u8>> = keys.into_iter().map(String::into_bytes).collect();
    keys.sort();
    keys.dedup();
    keys
}

fn set_bit(bm: &mut Vec<u64>, i: usize, v: bool) {
    while i >> 6 >= bm.len() {
        bm.push(0);
    }
    if v {
        bm[i >> 6] |= 1 << (i & 63);
    }
}

/// `newSuccinctSet`: a LOUDS trie built breadth first over sorted keys.
fn succinct(out: &mut Vec<u8>, keys: &[Vec<u8>]) {
    let (mut leaves, mut bitmap, mut labels) = (Vec::new(), Vec::new(), Vec::new());
    let mut l_idx = 0;
    let mut queue = vec![(0usize, keys.len(), 0usize)];
    let mut i = 0;
    while i < queue.len() {
        let (mut s, e, col) = queue[i];
        if col == keys[s].len() {
            s += 1;
            set_bit(&mut leaves, i, true);
        }
        let mut j = s;
        while j < e {
            let from = j;
            while j < e && keys[j][col] == keys[from][col] {
                j += 1;
            }
            queue.push((from, j, col + 1));
            labels.push(keys[from][col]);
            set_bit(&mut bitmap, l_idx, false);
            l_idx += 1;
        }
        set_bit(&mut bitmap, l_idx, true);
        l_idx += 1;
        i += 1;
    }
    out.push(0);
    for words in [&leaves, &bitmap] {
        uvarint(out, words.len() as u64);
        for w in words {
            out.extend_from_slice(&w.to_be_bytes());
        }
    }
    uvarint(out, labels.len() as u64);
    out.extend_from_slice(&labels);
}

fn to_u128(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(v) => (false, u128::from(u32::from(v))),
        IpAddr::V6(v) => (true, u128::from(v)),
    }
}

fn from_u128(v6: bool, n: u128) -> IpAddr {
    if v6 {
        IpAddr::V6(n.into())
    } else {
        IpAddr::V4((n as u32).into())
    }
}

/// Sorted, merged inclusive ranges (v4 before v6), like netipx.IPSet.
fn ranges(cidrs: &[(IpAddr, u8)]) -> Vec<(bool, u128, u128)> {
    let mut r: Vec<(bool, u128, u128)> = cidrs
        .iter()
        .map(|&(ip, p)| {
            let (v6, n) = to_u128(ip);
            let bits = if v6 { 128 } else { 32 };
            let host = bits - u32::from(p.min(bits as u8));
            let mask = if host == 128 {
                u128::MAX
            } else {
                (1u128 << host) - 1
            };
            (v6, n & !mask, (n & !mask) | mask)
        })
        .collect();
    r.sort();
    let mut merged: Vec<(bool, u128, u128)> = Vec::new();
    for x in r {
        match merged.last_mut() {
            Some(last) if last.0 == x.0 && x.1 <= last.2.saturating_add(1) => {
                last.2 = last.2.max(x.2)
            }
            _ => merged.push(x),
        }
    }
    merged
}

fn ip_set(out: &mut Vec<u8>, cidrs: &[(IpAddr, u8)]) {
    out.push(ITEM_IP_CIDR);
    out.push(1);
    let r = ranges(cidrs);
    out.extend_from_slice(&(r.len() as u64).to_be_bytes());
    for (v6, from, to) in r {
        for n in [from, to] {
            let bytes = match from_u128(v6, n) {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            };
            uvarint(out, bytes.len() as u64);
            out.extend_from_slice(&bytes);
        }
    }
}

pub fn write(rules: &[SrsRule]) -> Vec<u8> {
    let mut body = Vec::new();
    uvarint(&mut body, rules.len() as u64);
    for r in rules {
        body.push(0); // default rule
        if !r.domain.is_empty() || !r.domain_suffix.is_empty() {
            body.push(ITEM_DOMAIN);
            succinct(&mut body, &matcher_keys(&r.domain, &r.domain_suffix));
        }
        if !r.domain_keyword.is_empty() {
            strings(&mut body, ITEM_DOMAIN_KEYWORD, &r.domain_keyword);
        }
        if !r.domain_regex.is_empty() {
            strings(&mut body, ITEM_DOMAIN_REGEX, &r.domain_regex);
        }
        if !r.ip_cidr.is_empty() {
            ip_set(&mut body, &r.ip_cidr);
        }
        body.push(ITEM_FINAL);
        body.push(u8::from(r.invert));
    }
    let mut out = MAGIC.to_vec();
    out.push(VERSION);
    let mut z = ZlibEncoder::new(out, Compression::best());
    z.write_all(&body).expect("in-memory");
    z.finish().expect("in-memory")
}

// ---- reading ----

struct Cursor<'a> {
    b: &'a [u8],
}

impl Cursor<'_> {
    fn byte(&mut self) -> Result<u8> {
        let (&x, rest) = self
            .b
            .split_first()
            .ok_or(GeoError::Malformed("srs truncated"))?;
        self.b = rest;
        Ok(x)
    }

    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if n > self.b.len() {
            return Err(GeoError::Malformed("srs truncated"));
        }
        let (x, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(x)
    }

    fn uvarint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(GeoError::Malformed("srs varint"))
    }

    fn len(&mut self) -> Result<usize> {
        let n = usize::try_from(self.uvarint()?).map_err(|_| GeoError::Malformed("srs length"))?;
        if n > self.b.len() {
            return Err(GeoError::Malformed("srs length"));
        }
        Ok(n)
    }

    fn words(&mut self) -> Result<Vec<u64>> {
        let n = self.len()?;
        (0..n)
            .map(|_| {
                Ok(u64::from_be_bytes(
                    self.take(8)?.try_into().expect("8 bytes"),
                ))
            })
            .collect()
    }

    fn strings(&mut self) -> Result<Vec<String>> {
        let n = self.len()?;
        (0..n)
            .map(|_| {
                let l = self.len()?;
                String::from_utf8(self.take(l)?.to_vec())
                    .map_err(|_| GeoError::Malformed("srs utf-8"))
            })
            .collect()
    }
}

fn bit(bm: &[u64], i: usize) -> bool {
    bm.get(i >> 6).is_some_and(|w| w >> (i & 63) & 1 == 1)
}

/// All keys of a LOUDS trie: children of node `n` are the zeros before its terminating one; child ids follow BFS order.
fn succinct_keys(leaves: &[u64], bitmap: &[u64], labels: &[u8]) -> Result<Vec<Vec<u8>>> {
    let total = bitmap.len() * 64;
    let mut children: Vec<Vec<(u8, usize)>> = vec![Vec::new()];
    let (mut node, mut next_id, mut label_i) = (0usize, 1usize, 0usize);
    for i in 0..total {
        if node >= children.len() {
            break;
        }
        if bit(bitmap, i) {
            node += 1;
        } else {
            let l = *labels
                .get(label_i)
                .ok_or(GeoError::Malformed("srs labels"))?;
            label_i += 1;
            children[node].push((l, next_id));
            children.push(Vec::new());
            next_id += 1;
        }
    }
    if label_i != labels.len() {
        return Err(GeoError::Malformed("srs trie"));
    }
    let mut keys = Vec::new();
    let mut stack = vec![(0usize, Vec::new())];
    while let Some((n, key)) = stack.pop() {
        if bit(leaves, n) {
            keys.push(key.clone());
        }
        for &(l, c) in children[n].iter().rev() {
            let mut k = key.clone();
            k.push(l);
            stack.push((c, k));
        }
    }
    Ok(keys)
}

/// Splits an inclusive range into the fewest CIDR blocks.
fn ip_ranges_to_cidrs(v6: bool, mut from: u128, to: u128, out: &mut Vec<(IpAddr, u8)>) {
    let bits = if v6 { 128 } else { 32 };
    let last_of = |from: u128, host: u32| {
        if host >= 128 {
            u128::MAX
        } else {
            from | ((1u128 << host) - 1)
        }
    };
    loop {
        // the largest block aligned at `from` that stays within the range
        let mut host = if from == 0 {
            bits
        } else {
            from.trailing_zeros().min(bits)
        };
        while last_of(from, host) > to {
            host -= 1;
        }
        out.push((from_u128(v6, from), (bits - host) as u8));
        let last = last_of(from, host);
        if last >= to {
            return;
        }
        from = last + 1;
    }
}

pub fn read(bytes: &[u8]) -> Result<Vec<SrsRule>> {
    if bytes.len() < 4 || &bytes[..3] != MAGIC {
        return Err(GeoError::Malformed("not a sing-box rule set"));
    }
    if bytes[3] > MAX_VERSION {
        return Err(GeoError::Malformed("srs version"));
    }
    let mut body = Vec::new();
    ZlibDecoder::new(&bytes[4..])
        .read_to_end(&mut body)
        .map_err(|_| GeoError::Malformed("srs zlib"))?;
    let mut c = Cursor { b: &body };
    let n = c.uvarint()?;
    let mut rules = Vec::new();
    for _ in 0..n {
        if c.byte()? != 0 {
            return Err(GeoError::Malformed("srs logical rules aren't supported"));
        }
        let mut r = SrsRule::default();
        loop {
            match c.byte()? {
                ITEM_DOMAIN => {
                    c.byte()?;
                    let leaves = c.words()?;
                    let bitmap = c.words()?;
                    let l = c.len()?;
                    let labels = c.take(l)?.to_vec();
                    for key in succinct_keys(&leaves, &bitmap, &labels)? {
                        let k: String = String::from_utf8(key)
                            .map_err(|_| GeoError::Malformed("srs utf-8"))?
                            .chars()
                            .rev()
                            .collect();
                        match k.as_bytes().first() {
                            Some(&ROOT_LABEL) => r.domain_suffix.push(k[1..].to_string()),
                            Some(&PREFIX_LABEL) => r.domain_suffix.push(k[1..].to_string()),
                            _ => r.domain.push(k),
                        }
                    }
                }
                ITEM_DOMAIN_KEYWORD => r.domain_keyword = c.strings()?,
                ITEM_DOMAIN_REGEX => r.domain_regex = c.strings()?,
                ITEM_IP_CIDR => {
                    if c.byte()? != 1 {
                        return Err(GeoError::Malformed("srs ip set version"));
                    }
                    let count = u64::from_be_bytes(c.take(8)?.try_into().expect("8 bytes"));
                    for _ in 0..count {
                        let mut ends = [(false, 0u128); 2];
                        for e in &mut ends {
                            let l = c.len()?;
                            *e = match l {
                                4 => (
                                    false,
                                    u128::from(u32::from_be_bytes(
                                        c.take(4)?.try_into().expect("4"),
                                    )),
                                ),
                                16 => (
                                    true,
                                    u128::from_be_bytes(c.take(16)?.try_into().expect("16")),
                                ),
                                _ => return Err(GeoError::Malformed("srs ip length")),
                            };
                        }
                        ip_ranges_to_cidrs(ends[0].0, ends[0].1, ends[1].1, &mut r.ip_cidr);
                    }
                }
                ITEM_FINAL => {
                    r.invert = c.byte()? != 0;
                    break;
                }
                _ => {
                    return Err(GeoError::Malformed(
                        "srs item not supported for geo conversion",
                    ));
                }
            }
        }
        rules.push(r);
    }
    Ok(rules)
}
