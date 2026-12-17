//! "Receive from another device" / "Send to a device": the receiver (a TV, say) shows an 8-digit code and a QR
//! of `foxy://receive?a=<lan-ip>:<port>&c=<code>`; Foxy on another device scans the QR, or types the code and
//! finds the receiver on the LAN ([`PROBE`] / [`answer`] over UDP broadcast). No relay, no browser.
//!
//! The code is a SPAKE2 password: it never crosses the network, and a device that answers discovery without
//! knowing it gets one online guess per exchange ([`MAX_TRIES`] in all). Two HTTP requests:
//! 1. `POST /rx/1`, body = the sender's SPAKE2 message; reply = `<id>.<receiver's message>`.
//! 2. `POST /rx/2`, body = `<id>.<text sealed with the agreed key>`; reply = a proof of that key ([`Send::done`]),
//!    so a device that only answers discovery can't fake "Sent".
//!
//! Pure: the shell owns the sockets, the clock and the random bytes. The received text is untrusted input: the
//! shell hands it to the Add flow's preview and nothing is saved without the user's confirmation.

use super::B64;
use base64::Engine as _;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use rand_core_06::{CryptoRng, RngCore};
use sha2::Digest;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::net::IpAddr;

/// How long a code lives.
pub const TTL_MS: i64 = 5 * 60 * 1000;
/// The largest body accepted.
pub const MAX_BODY: usize = 64 * 1024;
/// The largest request head accepted.
pub const MAX_HEAD: usize = 8 * 1024;
/// Failed exchanges (wrong code, tampered or unknown) before the code dies.
pub const MAX_TRIES: u8 = 5;
/// Exchanges started but not finished that the receiver keeps (the oldest is dropped).
pub const MAX_PENDING: usize = 4;
/// Responders a sender tries per typed code: each one that isn't the receiver gets one guess.
pub const MAX_RESPONDERS: usize = 4;
/// The UDP port receivers listen on for [`PROBE`].
pub const DISCOVERY_PORT: u16 = 47593;
/// What a sender broadcasts to find receivers.
pub const PROBE: &[u8] = b"FOXY-RX?2";
/// Random bytes one SPAKE2 start draws (a wide scalar); see the test that pins it.
pub const SPAKE_RANDOM: usize = 64;
const ANSWER: &str = "FOXY-RX!2 ";
const ID_SENDER: &[u8] = b"foxy-receive-v2 sender";
const ID_RECEIVER: &[u8] = b"foxy-receive-v2 receiver";

/// What one request did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The full HTTP response to write back before closing the connection.
    pub response: Vec<u8>,
    /// The text that arrived (one-shot): hand it to the import preview.
    pub received: Option<String>,
    /// The code is dead (used, expired or too many tries): stop listening.
    pub closed: bool,
}

/// One receive session: a one-time 8-digit code.
#[derive(Clone)]
pub struct Receiver {
    code: String,
    expires_ms: i64,
    tries: u8,
    closed: bool,
    next_id: u32,
    pending: Vec<(u32, [u8; 32])>,
}

impl std::fmt::Debug for Receiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Receiver").field("expires_ms", &self.expires_ms).field("closed", &self.closed).finish_non_exhaustive()
    }
}

impl Receiver {
    /// A new session from 8 random bytes (the code) that lives [`TTL_MS`] from `now_ms`.
    pub fn new(random: [u8; 8], now_ms: i64) -> Self {
        let code = format!("{:08}", u64::from_le_bytes(random) % 100_000_000); // bias ~2^-37: negligible
        Self { code, expires_ms: now_ms + TTL_MS, tries: 0, closed: false, next_id: 0, pending: Vec::new() }
    }

    /// The code as shown: "4821 0937" (the shell localises the digits).
    pub fn shown(&self) -> String {
        format!("{} {}", &self.code[..4], &self.code[4..])
    }

    /// The QR code's text for a receiver listening on `host:port` (an IPv6 host goes in brackets).
    pub fn qr(&self, host: &str, port: u16) -> String {
        let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        format!("foxy://receive?a={host}:{port}&c={}", self.code)
    }

    /// When the code expires (Unix ms), for the countdown.
    pub fn expires_ms(&self) -> i64 {
        self.expires_ms
    }

    pub fn closed(&self, now_ms: i64) -> bool {
        self.closed || now_ms >= self.expires_ms
    }

    /// The reply to a discovery datagram from `peer`, if it's a [`PROBE`] from the LAN and the code is live.
    pub fn answer(&self, datagram: &[u8], peer: IpAddr, port: u16, now_ms: i64) -> Option<Vec<u8>> {
        (datagram == PROBE && is_local(peer) && !self.closed(now_ms)).then(|| format!("{ANSWER}{port}").into_bytes())
    }

    /// Answers one request from `peer`. Only private, link-local and loopback peers are served. `random`:
    /// [`SPAKE_RANDOM`] fresh bytes (used by `/rx/1`).
    pub fn handle(&mut self, request: &[u8], peer: IpAddr, now_ms: i64, random: [u8; SPAKE_RANDOM]) -> Reply {
        if !is_local(peer) {
            return self.reply(403, "");
        }
        if self.closed(now_ms) {
            self.closed = true;
            return self.reply(410, "");
        }
        let Some(req) = Request::parse(request) else { return self.reply(400, "") };
        if req.method != "POST" {
            return self.reply(405, "");
        }
        if req.length > MAX_BODY {
            return self.reply(413, "");
        }
        let body = std::str::from_utf8(req.body).unwrap_or("").trim();
        match req.path {
            // free: no guess is possible without the second request
            "/rx/1" => {
                let Some(msg_a) = B64.decode(body).ok() else { return self.reply(400, "") };
                let (spake, msg_b) = Spake2::<Ed25519Group>::start_b_with_rng(
                    &Password::new(&self.code),
                    &Identity::new(ID_SENDER),
                    &Identity::new(ID_RECEIVER),
                    Bytes(&random),
                );
                let Ok(key) = spake.finish(&msg_a) else { return self.reply(400, "") };
                let Ok(key) = <[u8; 32]>::try_from(key) else { return self.reply(400, "") };
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                if self.pending.len() >= MAX_PENDING {
                    self.pending.remove(0);
                }
                self.pending.push((id, key));
                self.reply(200, &format!("{id}.{}", B64.encode(msg_b)))
            }
            "/rx/2" => {
                let (id, sealed) = body.split_once('.').unwrap_or(("", ""));
                let key = id.parse::<u32>().ok().and_then(|id| {
                    let i = self.pending.iter().position(|(p, _)| *p == id)?;
                    Some(self.pending.remove(i).1) // an exchange is used once, right or wrong
                });
                let text = key.and_then(|k| open(&k, sealed).map(|t| (k, t)));
                match text {
                    Some((key, text)) if !text.trim().is_empty() && !text.contains('\0') => {
                        self.closed = true;
                        let mut r = self.reply(200, &B64.encode(proof(&key)));
                        r.received = Some(text.trim().to_string());
                        r
                    }
                    _ => {
                        self.tries += 1;
                        if self.tries >= MAX_TRIES {
                            self.closed = true;
                        }
                        self.reply(403, "")
                    }
                }
            }
            _ => self.reply(404, ""),
        }
    }

    fn reply(&self, status: u16, body: &str) -> Reply {
        Reply { response: response(status, body), received: None, closed: self.closed }
    }
}

/// A receiver read from a scanned QR code: where it listens and its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanned {
    pub host: String,
    pub port: u16,
    pub code: String,
}

/// The receiver behind a scanned QR text, if it is a Foxy receive code on a private, link-local or loopback
/// address. A code pointing anywhere else is refused, so a planted QR can't pull secrets off the device.
pub fn scanned(text: &str) -> Option<Scanned> {
    let q = text.trim().strip_prefix("foxy://receive?")?;
    let field = |k: &str| q.split('&').find_map(|p| p.strip_prefix(k)?.strip_prefix('='));
    let (addr, code) = (field("a")?, normalize(field("c")?)?);
    let (host, port) = match addr.strip_prefix('[') {
        Some(v6) => v6.split_once("]:")?,
        None => addr.rsplit_once(':')?,
    };
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    is_local(host.parse().ok()?).then(|| Scanned { host: host.to_string(), port, code })
}

/// A typed code as 8 ASCII digits: Persian and Arabic-Indic digits are mapped, spaces and dashes dropped.
/// `None` unless exactly 8 digits remain.
pub fn normalize(typed: &str) -> Option<String> {
    let mut out = String::new();
    for c in typed.chars() {
        let d = match c {
            '0'..='9' => c as u32 - '0' as u32,
            '۰'..='۹' => c as u32 - '۰' as u32,
            '٠'..='٩' => c as u32 - '٠' as u32,
            ' ' | '-' | '\u{a0}' | '\u{200c}' | '\u{200e}' | '\u{200f}' => continue,
            _ => return None,
        };
        out.push(char::from_digit(d, 10)?);
    }
    (out.len() == 8).then_some(out)
}

/// Whether `text` fits in one send: the sealed `/rx/2` body (with the longest exchange id) is at most [`MAX_BODY`].
/// Check before sending; a receiver refuses a longer one.
pub fn fits(text: &str) -> bool {
    let id = u32::MAX.to_string().len() + 1; // "<id>."
    id + (text.len() + 16).div_ceil(3) * 4 <= MAX_BODY // base64 of the text and its 16-byte tag
}

/// The TCP port in a discovery answer.
pub fn answered_port(datagram: &[u8]) -> Option<u16> {
    std::str::from_utf8(datagram).ok()?.strip_prefix(ANSWER)?.trim().parse().ok().filter(|p| *p != 0)
}

/// One send attempt to one receiver: `start` → write its request, read the reply → [`Send::seal`] → write
/// that, read the reply → [`Send::done`].
pub struct Send {
    spake: Option<Spake2<Ed25519Group>>,
    key: Option<[u8; 32]>,
}

impl Send {
    /// The first request for `code` (typed or scanned; see [`normalize`]), or `None` if it isn't 8 digits.
    /// `random`: [`SPAKE_RANDOM`] fresh bytes.
    pub fn start(code: &str, random: [u8; SPAKE_RANDOM]) -> Option<(Self, Vec<u8>)> {
        let code = normalize(code)?;
        let (spake, msg) = Spake2::<Ed25519Group>::start_a_with_rng(
            &Password::new(&code),
            &Identity::new(ID_SENDER),
            &Identity::new(ID_RECEIVER),
            Bytes(&random),
        );
        Some((Self { spake: Some(spake), key: None }, request("/rx/1", &B64.encode(msg))))
    }

    /// The second request, carrying `text` sealed with the agreed key, from the first reply. `None` when the
    /// reply isn't a receiver's (the caller tries the next responder).
    pub fn seal(&mut self, reply: &[u8], text: &str) -> Option<Vec<u8>> {
        let (id, msg_b) = ok_body(reply)?.split_once('.')?;
        let key: [u8; 32] = self.spake.take()?.finish(&B64.decode(msg_b).ok()?).ok()?.try_into().ok()?;
        self.key = Some(key);
        let sealed = ChaCha20Poly1305::new(&derive(&key, b"text").into())
            .encrypt(&[0u8; 12].into(), Payload { msg: text.as_bytes(), aad: ID_SENDER })
            .expect("in-memory encryption doesn't fail");
        Some(request("/rx/2", &format!("{id}.{}", B64.encode(sealed))))
    }

    /// Whether the receiver took the text: its reply proves it holds the same key (so it knew the code).
    pub fn done(&self, reply: &[u8]) -> bool {
        let (Some(key), Some(body)) = (self.key, ok_body(reply)) else { return false };
        B64.decode(body).is_ok_and(|p| same(&p, &proof(&key)))
    }
}

/// Whether the shell has read a whole request or response (or enough to refuse it): the head is in and the
/// body is as long as its `Content-Length`, or either is over its limit. The shell reads until this is true.
pub fn complete(buf: &[u8]) -> bool {
    match buf.windows(4).position(|w| w == b"\r\n\r\n") {
        None => buf.len() > MAX_HEAD,
        Some(end) => {
            let length = content_length(&buf[..end]).unwrap_or(0);
            length > MAX_BODY || buf.len() >= end + 4 + length
        }
    }
}

/// A private (RFC 1918 / ULA), link-local or loopback address: the LAN, never the internet.
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local(IpAddr::V4(v4)),
            None => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

fn open(key: &[u8; 32], sealed: &str) -> Option<String> {
    let plain = ChaCha20Poly1305::new(&derive(key, b"text").into())
        .decrypt(&[0u8; 12].into(), Payload { msg: &B64.decode(sealed).ok()?, aad: ID_SENDER })
        .ok()?;
    String::from_utf8(plain).ok()
}

/// Separate keys for the text and the proof, so no key and nonce pair is used twice.
fn derive(key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    sha2::Sha256::new().chain_update(b"foxy-receive-v2 ").chain_update(label).chain_update(key).finalize().into()
}

fn proof(key: &[u8; 32]) -> [u8; 32] {
    derive(key, b"proof")
}

fn request(path: &str, body: &str) -> Vec<u8> {
    format!("POST {path} HTTP/1.1\r\nHost: foxy\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
        .into_bytes()
}

fn response(status: u16, body: &str) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        413 => "Payload Too Large",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The body of a 200 reply.
fn ok_body(reply: &[u8]) -> Option<&str> {
    if !(reply.starts_with(b"HTTP/1.1 200") || reply.starts_with(b"HTTP/1.0 200")) {
        return None;
    }
    let end = reply.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some(std::str::from_utf8(&reply[end + 4..]).ok()?.trim())
}

/// The shell's random bytes as an RNG for spake2. They come from the OS CSPRNG; running out is a bug (pinned
/// by a test against [`SPAKE_RANDOM`]), so it panics rather than repeat bytes.
struct Bytes<'a>(&'a [u8]);

impl RngCore for Bytes<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        assert!(dest.len() <= self.0.len(), "share::receive: spake2 drew more than SPAKE_RANDOM bytes");
        let (head, rest) = self.0.split_at(dest.len());
        dest.copy_from_slice(head);
        self.0 = rest;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Bytes<'_> {}

struct Request<'a> {
    method: &'a str,
    path: &'a str,
    length: usize,
    body: &'a [u8],
}

impl<'a> Request<'a> {
    fn parse(buf: &'a [u8]) -> Option<Self> {
        let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&buf[..end]).ok()?;
        let mut words = head.lines().next()?.split(' ');
        let (method, path) = (words.next()?, words.next()?);
        let length = content_length(&buf[..end]).unwrap_or(0);
        let body = &buf[end + 4..];
        Some(Self { method, path, length, body: &body[..body.len().min(length)] })
    }
}

fn content_length(head: &[u8]) -> Option<usize> {
    std::str::from_utf8(head).ok()?.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("content-length") { v.trim().parse().ok() } else { None }
    })
}

/// Constant-time comparison.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAN: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 7));
    const NOW: i64 = 1_000_000;

    fn rnd(seed: u8) -> [u8; SPAKE_RANDOM] {
        std::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
    }

    fn receiver() -> Receiver {
        Receiver::new(12_345_678_901u64.to_le_bytes(), NOW)
    }

    /// A whole send of `text` with `code`; returns what the receiver got and whether the sender saw "Sent".
    fn send(r: &mut Receiver, code: &str, text: &str, seed: u8) -> (Option<String>, bool) {
        let (mut s, req1) = Send::start(code, rnd(seed)).unwrap();
        let rep1 = r.handle(&req1, LAN, NOW, rnd(seed ^ 0x55));
        let Some(req2) = s.seal(&rep1.response, text) else { return (None, false) };
        let rep2 = r.handle(&req2, LAN, NOW, rnd(0));
        (rep2.received, s.done(&rep2.response))
    }

    #[test]
    fn the_right_code_sends_once() {
        let mut r = receiver();
        assert_eq!(r.shown().len(), 9);
        let code = r.shown();
        assert_eq!(send(&mut r, &code, " https://sub.example/abc ", 1), (Some("https://sub.example/abc".into()), true));
        assert!(r.closed(NOW));
        assert_eq!(send(&mut r, &code, "again", 2), (None, false), "one-shot");
    }

    #[test]
    fn wrong_codes_burn_tries_and_never_send() {
        let mut r = receiver();
        let right = r.shown();
        for i in 0..MAX_TRIES {
            assert_eq!(send(&mut r, "1111 1111", "secret", i), (None, false));
            assert_eq!(r.closed(NOW), i + 1 == MAX_TRIES);
        }
        assert_eq!(send(&mut r, &right, "secret", 9).0, None, "dead after 5 wrong codes");
    }

    #[test]
    fn a_fake_receiver_cant_fake_sent() {
        // a device that answers discovery but doesn't know the code: it can't open the text or prove the key
        let mut fake = Receiver::new(1u64.to_le_bytes(), NOW);
        let (mut s, req1) = Send::start("4821 0937", rnd(3)).unwrap();
        let rep1 = fake.handle(&req1, LAN, NOW, rnd(4));
        let req2 = s.seal(&rep1.response, "https://sub.example/secret").unwrap();
        assert!(!String::from_utf8_lossy(&req2).contains("sub.example"));
        assert!(fake.handle(&req2, LAN, NOW, rnd(0)).received.is_none());
        assert!(!s.done(&response(200, "")) && !s.done(&response(200, &B64.encode([0u8; 32]))));
    }

    #[test]
    fn refuses_strangers_old_codes_and_big_bodies() {
        let mut r = receiver();
        let (_, req1) = Send::start(&r.shown(), rnd(1)).unwrap();
        let wan = "8.8.8.8".parse().unwrap();
        assert!(r.handle(&req1, wan, NOW, rnd(0)).response.starts_with(b"HTTP/1.1 403"));
        assert!(r.answer(PROBE, wan, 1, NOW).is_none());
        assert_eq!(answered_port(&r.answer(PROBE, LAN, 4242, NOW).unwrap()), Some(4242));
        assert!(r.answer(b"hello", LAN, 1, NOW).is_none());
        assert!(r.answer(PROBE, LAN, 1, NOW + TTL_MS).is_none());
        assert!(r.handle(&req1, LAN, NOW + TTL_MS, rnd(0)).closed);
        let mut big = receiver();
        let huge = request("/rx/2", &"x".repeat(MAX_BODY + 1));
        assert!(big.handle(&huge, LAN, NOW, rnd(0)).response.starts_with(b"HTTP/1.1 413"));
        // an unknown exchange id counts as a wrong code
        big.handle(&request("/rx/2", "7.AAAA"), LAN, NOW, rnd(0));
        assert_eq!(big.tries, 1);
    }

    #[test]
    fn spake_draws_exactly_its_random_bytes() {
        // a dependency bump that draws more panics in Bytes; one that draws less would leave this unequal
        let mut b = Bytes(&[7; SPAKE_RANDOM + 1]);
        let _ = Spake2::<Ed25519Group>::start_a_with_rng(&Password::new("1"), &Identity::new(b"a"), &Identity::new(b"b"), &mut b);
        assert_eq!(b.0.len(), 1);
    }

    #[test]
    fn codes_and_qr() {
        assert_eq!(normalize("۴۸۲۱ ۰۹۳۷").as_deref(), Some("48210937"));
        assert_eq!(normalize("٤٨٢١-٠٩٣٧").as_deref(), Some("48210937"));
        assert_eq!(normalize("4821 093"), None);
        assert_eq!(normalize("4821 093x"), None);
        let r = receiver();
        let s = scanned(&r.qr("192.168.1.20", 8080)).unwrap();
        assert_eq!((s.host.as_str(), s.port, s.code.replace(' ', "")), ("192.168.1.20", 8080, r.shown().replace(' ', "")));
        assert_eq!(scanned(&r.qr("fe80::1", 9)).unwrap().host, "fe80::1");
        assert!(scanned(&r.qr("203.0.113.5", 9)).is_none(), "outside the LAN");
        assert!(scanned("foxy://import?v=1&d=abc").is_none());
        assert!(scanned("vless://a@b:1").is_none());
    }

    #[test]
    fn fits_matches_what_the_receiver_takes() {
        let largest = (0..MAX_BODY).rev().find(|n| fits(&"x".repeat(*n))).unwrap();
        assert!(!fits(&"x".repeat(largest + 1)));
        // the test exchange's id is "0", shorter than the worst case fits() allows for: 12 more bytes is over anyway
        for (n, taken) in [(largest, true), (largest + 12, false)] {
            let mut r = receiver();
            let code = r.shown();
            assert_eq!(send(&mut r, &code, &"x".repeat(n), 1).0.is_some(), taken, "{n} bytes");
        }
    }

    #[test]
    fn complete_waits_for_the_body() {
        let req = request("/rx/1", "hello");
        assert!(!complete(&req[..req.len() - 1]));
        assert!(complete(&req));
        assert!(complete(&vec![b'a'; MAX_HEAD + 1]));
        assert!(complete(format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1).as_bytes()));
    }
}
