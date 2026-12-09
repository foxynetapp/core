//! Signed bodies (USUB §8.2): a detached Ed25519 signature over `"usub-v1\n" + media type + "\n" + body bytes`, from
//! the `USUB-Signature` header or the `.sig` file the platform fetched ([`SIG_FILE_HEADER`]). Pinning on first use,
//! then every body must verify with a pinned key, carry the pinned `id` and not go back in `issued_at`.

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};

use super::Reject;
use super::decode::{self, b64_any};
use crate::model::UsubState;

/// Where the platform puts the text of the `.sig` file it fetched (`HttpRequest::signature_file`).
pub const SIG_FILE_HEADER: &str = "x-foxy-usub-sig-file";
pub const JSON: &str = "application/vnd.usub.v1+json";
pub const PROTOBUF: &str = "application/vnd.usub.v1+protobuf";
const MAX_KEYS: usize = 4;

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// The media type the signature covers: the served USUB type, else the one detected from the bytes (§8.2).
pub fn media_type(headers: &[(String, String)], body: &[u8]) -> &'static str {
    let served = header(headers, "content-type").map(|c| c.split(';').next().unwrap_or_default().trim().to_ascii_lowercase());
    match served.as_deref() {
        Some(PROTOBUF) => PROTOBUF,
        Some(JSON) => JSON,
        _ if decode::is_wire(body) => PROTOBUF,
        _ => JSON,
    }
}

/// The candidate signatures: the header alone when present, else up to 4 lines of the `.sig` file (512 bytes).
pub fn signatures(headers: &[(String, String)]) -> Vec<Signature> {
    let parse = |s: &str| b64_any(s.trim()).and_then(|b| <[u8; 64]>::try_from(b).ok()).map(|b| Signature::from_bytes(&b));
    if let Some(h) = header(headers, "usub-signature") {
        return parse(h).into_iter().collect();
    }
    match header(headers, SIG_FILE_HEADER).filter(|f| f.len() <= 512) {
        Some(f) => f.lines().filter(|l| !l.trim().is_empty()).take(4).filter_map(parse).collect(),
        None => Vec::new(),
    }
}

/// Standard base64 keys of 32 bytes (at most 4).
pub fn keys(list: &[String]) -> Vec<VerifyingKey> {
    list.iter()
        .take(MAX_KEYS)
        .filter_map(|k| b64_any(k).and_then(|b| <[u8; 32]>::try_from(b).ok()))
        .filter_map(|b| VerifyingKey::from_bytes(&b).ok())
        .collect()
}

/// Whether any signature verifies with any key.
pub fn verifies(body: &[u8], media: &str, sigs: &[Signature], keys: &[VerifyingKey]) -> bool {
    let mut msg = format!("usub-v1\n{media}\n").into_bytes();
    msg.extend_from_slice(body);
    sigs.iter().any(|s| keys.iter().any(|k| k.verify_strict(&msg, s).is_ok()))
}

/// The key's fingerprint as shown to the user: the first 16 bytes of its SHA-256, hex in groups.
pub fn fingerprint(key_b64: &str) -> String {
    use sha2::Digest;
    let raw = b64_any(key_b64).unwrap_or_default();
    let h = sha2::Sha256::digest(&raw);
    h[..16].chunks(2).map(|c| format!("{:02X}{:02X}", c[0], c[1])).collect::<Vec<_>>().join(":")
}

pub fn std_b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// What a body's signature means for the subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// Verified with a pinned key: moves, backups and the login URL count.
    Signed,
    /// Pinned now (trust on first use): the keys and id are pinned, but this body's moves, backups and login URL
    /// don't count, since nothing vouched for the key yet (a man in the middle could have pinned his own).
    PinnedNow,
    /// No pin and no valid signature: the body is used, moves and backups are ignored.
    Unsigned,
}

/// Checks a body against the previous state's pins and updates `state` (the new body's envelope) with what to pin.
/// `body_keys` are the keys the body's `signing` section lists (`None` = no section). An `Err` is a refresh error:
/// the old data stays (§8.2 "this rule prevents a downgrade").
pub fn check(
    prev: Option<&UsubState>,
    state: &mut UsubState,
    body: &[u8],
    headers: &[(String, String)],
    body_keys: Option<&[String]>,
) -> Result<Trust, Reject> {
    let sigs = signatures(headers);
    let media = media_type(headers, body);
    let pinned: &[String] = prev.map(|p| p.pinned_keys.as_slice()).unwrap_or_default();
    if pinned.is_empty() {
        let offered = body_keys.unwrap_or_default();
        // pin only from a full body: a partial one rests on sections that nothing signed
        if !state.partial && !offered.is_empty() && verifies(body, media, &sigs, &keys(offered)) {
            // trust on first use: the body's keys and id from now on
            state.pinned_keys = offered.iter().take(MAX_KEYS).cloned().collect();
            state.want_sig = false;
            return Ok(Trust::PinnedNow);
        }
        // a signing provider whose signature didn't come (or didn't verify): ask for the .sig file next time
        state.want_sig = !offered.is_empty();
        return Ok(Trust::Unsigned);
    }
    let prev = prev.expect("pinned keys come from a previous state");
    if !verifies(body, media, &sigs, &keys(pinned)) {
        let other = body_keys.is_some_and(|k| verifies(body, media, &sigs, &keys(k)));
        return Err(Reject(if other {
            "the provider's signing key changed: confirm the new key or import the subscription again".into()
        } else if sigs.is_empty() {
            "the subscription is signed, but this answer has no signature".into()
        } else {
            "the subscription's signature doesn't verify".into()
        }));
    }
    if state.id != prev.id {
        return Err(Reject("the signed body is for another subscription id".into()));
    }
    if state.issued_at < prev.issued_at {
        return Err(Reject("the signed body is older than the one applied (replay)".into()));
    }
    // rotation: a signed body that carries `signing` replaces the pinned set
    state.pinned_keys = match body_keys {
        Some(k) if !k.is_empty() => k.iter().take(MAX_KEYS).cloned().collect(),
        _ => prev.pinned_keys.clone(),
    };
    state.want_sig = false;
    Ok(Trust::Signed)
}

/// A first import from a link with `key` (§6.8): the body must be signed by that key; the pinned set is the body's
/// `signing.keys` (which must include it), or the key alone when the body lists none.
pub fn check_link_key(
    state: &mut UsubState,
    body: &[u8],
    headers: &[(String, String)],
    body_keys: Option<&[String]>,
    link_key: &str,
) -> Result<(), Reject> {
    if !verifies(body, media_type(headers, body), &signatures(headers), &keys(&[link_key.to_string()])) {
        return Err(Reject("the subscription isn't signed by the key in the link".into()));
    }
    state.pinned_keys = match body_keys.filter(|k| !k.is_empty()) {
        Some(k) if keys(k).iter().any(|x| keys(&[link_key.to_string()]).contains(x)) => k.iter().take(MAX_KEYS).cloned().collect(),
        Some(_) => return Err(Reject("the body's signing keys don't include the key in the link".into())),
        None => vec![link_key.to_string()],
    };
    state.want_sig = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sign(k: &SigningKey, body: &[u8]) -> String {
        let mut msg = format!("usub-v1\n{JSON}\n").into_bytes();
        msg.extend_from_slice(body);
        std_b64(&k.sign(&msg).to_bytes())
    }

    #[test]
    fn tofu_then_pinned() {
        let k = SigningKey::from_bytes(&[7; 32]);
        let pubkey = std_b64(k.verifying_key().as_bytes());
        let body = br#"{"format":"usub"}"#;
        let h = vec![("Content-Type".into(), format!("{JSON}; charset=utf-8")), ("USUB-Signature".into(), sign(&k, body))];
        let mut st = UsubState { id: "s".into(), issued_at: 10, ..Default::default() };
        assert_eq!(check(None, &mut st, body, &h, Some(&[pubkey.clone()])).unwrap(), Trust::PinnedNow);
        assert_eq!(st.pinned_keys, [pubkey.clone()]);
        // pinned: an unsigned answer, another id or an older body is a refresh error
        let mut next = UsubState { id: "s".into(), issued_at: 11, ..Default::default() };
        assert!(check(Some(&st), &mut next.clone(), body, &[], None).is_err());
        assert!(check(Some(&st), &mut UsubState { id: "t".into(), issued_at: 11, ..Default::default() }, body, &h, None).is_err());
        assert!(check(Some(&st), &mut UsubState { id: "s".into(), issued_at: 9, ..Default::default() }, body, &h, None).is_err());
        assert_eq!(check(Some(&st), &mut next, body, &h, None).unwrap(), Trust::Signed);
        assert_eq!(next.pinned_keys, [pubkey.clone()]);
        // the .sig file (one bad line, one good) works like the header
        let file = vec![(SIG_FILE_HEADER.into(), format!("{}\n{}", std_b64(&[0; 64]), sign(&k, body)))];
        assert_eq!(check(Some(&st), &mut UsubState { id: "s".into(), issued_at: 12, ..Default::default() }, body, &file, None).unwrap(), Trust::Signed);
        // a body signed by an unknown key: "provider key changed"
        let k2 = SigningKey::from_bytes(&[8; 32]);
        let h2 = vec![("USUB-Signature".into(), sign(&k2, body))];
        let e = check(Some(&st), &mut next.clone(), body, &h2, Some(&[std_b64(k2.verifying_key().as_bytes())])).unwrap_err();
        assert!(e.0.contains("key changed"));
        // unpinned and unsigned, but the body lists keys: fetch the .sig next time
        let mut u = UsubState::default();
        assert_eq!(check(None, &mut u, body, &[], Some(&[pubkey])).unwrap(), Trust::Unsigned);
        assert!(u.want_sig);
        assert_eq!(fingerprint(&std_b64(&[0; 32])).len(), 39);
    }
}
