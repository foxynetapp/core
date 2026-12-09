//! Provider logos (USUB §4.9): fetched only right after a refresh, only on the subscription URL's own host, checked
//! by hash, size and format. When the body declares none (or it fails), `/favicon.ico` on that origin is the
//! fallback (ICO or PNG, revalidated by ETag at most once a day).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 64 KiB for a logo and a favicon alike.
pub const MAX_BYTES: u64 = 64 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogoKind {
    Light,
    Dark,
    /// `/favicon.ico` on the subscription's origin, shown for the light and the dark theme.
    Favicon,
}

/// A checked picture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoFile {
    /// `image/png`, `image/svg+xml` or `image/x-icon`.
    pub mime: String,
    pub bytes: Vec<u8>,
}

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// The URL's host (lowercase, no port), when it is https.
pub fn https_host(url: &str) -> Option<String> {
    let o = super::login::origin(url)?;
    let a = &o["https://".len()..];
    Some(match a.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?.to_string(),
        None => a.split(':').next()?.to_string(),
    })
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn png_size(b: &[u8]) -> Option<(u32, u32)> {
    if !b.starts_with(PNG) || b.len() < 24 || &b[12..16] != b"IHDR" {
        return None;
    }
    let n = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().expect("4 bytes"));
    Some((n(16), n(20)))
}

/// A declared logo: PNG up to 512×512 or a static SVG.
pub fn check_logo(b: &[u8]) -> Result<LogoFile, String> {
    if b.len() as u64 > MAX_BYTES {
        return Err("the logo is over 64 KiB".into());
    }
    if let Some((w, h)) = png_size(b) {
        return if w <= 512 && h <= 512 && w > 0 && h > 0 {
            Ok(LogoFile { mime: "image/png".into(), bytes: b.to_vec() })
        } else {
            Err("the PNG logo is over 512×512".into())
        };
    }
    let text = std::str::from_utf8(b).map_err(|_| "the logo is neither PNG nor SVG".to_string())?;
    static_svg(text)?;
    Ok(LogoFile { mime: "image/svg+xml".into(), bytes: b.to_vec() })
}

/// Accepts only an SVG that is static shapes already; anything else refuses the whole file (the favicon is the
/// fallback). Refusing is the sanitiser: what passes is shown unchanged. Element names come from an allowlist (a
/// prefixed `x:script` isn't on it), and there is no CSS (`style`), no character or CSS escapes (`&`, `\`), no
/// NUL, and no reference other than an internal `#id`.
fn static_svg(t: &str) -> Result<(), String> {
    const ELEMENTS: &[&str] = &["svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "text",
        "tspan", "defs", "lineargradient", "radialgradient", "stop", "clippath", "mask", "symbol", "use", "title", "desc"];
    let l = t.trim_start_matches('\u{feff}').to_ascii_lowercase();
    let refuse = |why: &str| Err(format!("the SVG logo has {why}"));
    if !l.contains("<svg") {
        return Err("the logo is neither PNG nor SVG".into());
    }
    if let Some(c) = l.chars().find(|c| matches!(c, '&' | '\\' | '\0') || (c.is_control() && !c.is_ascii_whitespace())) {
        return refuse(&format!("the character {c:?}"));
    }
    for bad in ["style", "javascript:", "data:", "@import", "animation", "image-set", "url("] {
        if l.contains(bad) && !(bad == "url(" && l.match_indices("url(").all(|(i, _)| l[i + 4..].trim_start().trim_start_matches(['"', '\'']).starts_with('#'))) {
            return refuse(bad);
        }
    }
    let lead = l.find(|c: char| !c.is_whitespace()).unwrap_or(0);
    for (i, _) in l.match_indices('<') {
        let rest = &l[i + 1..];
        if rest.starts_with("!--") || rest.starts_with('/') {
            continue;
        }
        if rest.starts_with("?xml ") && i == lead {
            if rest.split("?>").next().is_some_and(|d| d.contains("encoding") && !d.contains("utf-8")) {
                return refuse("an encoding other than UTF-8");
            }
            continue;
        }
        let name: String = rest.chars().take_while(|c| !c.is_whitespace() && !matches!(c, '/' | '>')).collect();
        if !ELEMENTS.contains(&name.as_str()) {
            return refuse(&format!("the element <{name}>"));
        }
    }
    // attributes: no event handlers, links only to an internal #id
    let bytes = l.as_bytes();
    for (i, _) in l.match_indices("on") {
        let before = i.checked_sub(1).map(|j| bytes[j]);
        let word = l[i + 2..].chars().take_while(|c| c.is_ascii_alphabetic()).count();
        let after = l[i + 2 + word..].trim_start().starts_with('=');
        if before.is_some_and(|c| c.is_ascii_whitespace() || c == b'/' || c == b'"' || c == b'\'') && word > 0 && after {
            return refuse("an event attribute");
        }
    }
    for (i, _) in l.match_indices("href") {
        let rest = l[i + 4..].trim_start();
        if let Some(v) = rest.strip_prefix('=') {
            let v = v.trim_start().trim_start_matches(['"', '\'']);
            if !v.starts_with('#') {
                return refuse("an external reference");
            }
        }
    }
    Ok(())
}

/// The favicon fallback: PNG, or from an ICO the largest image up to 256×256 (as PNG when it is one, else a
/// one-image ICO).
pub fn check_favicon(b: &[u8]) -> Result<LogoFile, String> {
    if b.len() as u64 > MAX_BYTES {
        return Err("the favicon is over 64 KiB".into());
    }
    if let Some((w, h)) = png_size(b) {
        return if w <= 256 && h <= 256 && w > 0 && h > 0 {
            Ok(LogoFile { mime: "image/png".into(), bytes: b.to_vec() })
        } else {
            Err("the favicon is over 256×256".into())
        };
    }
    if b.len() < 6 || b[0..4] != [0, 0, 1, 0] {
        return Err("the favicon is neither ICO nor PNG".into());
    }
    let count = usize::from(u16::from_le_bytes([b[4], b[5]]));
    let mut best: Option<(u32, &[u8], &[u8])> = None;
    for e in 0..count {
        let Some(d) = b.get(6 + e * 16..6 + e * 16 + 16) else { break };
        let side = |x: u8| if x == 0 { 256 } else { u32::from(x) };
        let (w, h) = (side(d[0]), side(d[1]));
        let size = u32::from_le_bytes(d[8..12].try_into().expect("4 bytes")) as usize;
        let off = u32::from_le_bytes(d[12..16].try_into().expect("4 bytes")) as usize;
        let Some(img) = b.get(off..off.saturating_add(size)) else { continue };
        if best.is_none_or(|(a, _, _)| w * h > a) {
            best = Some((w * h, d, img));
        }
    }
    let (_, entry, img) = best.ok_or("the favicon has no image")?;
    if png_size(img).is_some_and(|(w, h)| w <= 256 && h <= 256) {
        return Ok(LogoFile { mime: "image/png".into(), bytes: img.to_vec() });
    }
    if img.starts_with(PNG) {
        return Err("the favicon is over 256×256".into());
    }
    // a bitmap entry: one image, at offset 22
    let mut out = vec![0, 0, 1, 0, 1, 0];
    out.extend_from_slice(&entry[..12]);
    out.extend_from_slice(&22u32.to_le_bytes());
    out.extend_from_slice(img);
    Ok(LogoFile { mime: "image/x-icon".into(), bytes: out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(w: u32, h: u32) -> Vec<u8> {
        let mut b = PNG.to_vec();
        b.extend_from_slice(&13u32.to_be_bytes());
        b.extend_from_slice(b"IHDR");
        b.extend_from_slice(&w.to_be_bytes());
        b.extend_from_slice(&h.to_be_bytes());
        b
    }

    #[test]
    fn formats() {
        assert_eq!(check_logo(&png(512, 64)).unwrap().mime, "image/png");
        assert!(check_logo(&png(513, 64)).is_err());
        let ok = r##"<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="g"/></defs>
            <rect fill="url(#g)" width="4" height="4"/><use href="#g"/><!-- note --><polygon points="0,0 1,1"/></svg>"##;
        assert_eq!(check_logo(ok.as_bytes()).unwrap().mime, "image/svg+xml");
        for bad in [
            r#"<svg><script>alert(1)</script></svg>"#,
            r#"<svg onload="x()"></svg>"#,
            r#"<svg><rect onclick = "x()"/></svg>"#,
            r#"<svg><use href="https://evil.example/a.svg#x"/></svg>"#,
            r#"<svg><use xlink:href = 'data:image/svg+xml,x'/></svg>"#,
            r#"<svg><rect style="fill:url(https://evil.example/)"/></svg>"#,
            r#"<!DOCTYPE svg [<!ENTITY x "y">]><svg/>"#,
            r#"<svg><foreignObject/></svg>"#,
            r#"<svg><animate attributeName="x"/></svg>"#,
            r#"<svg><style>@import url(x.css)</style></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><x:script xmlns:x="http://www.w3.org/2000/svg">a()</x:script></svg>"#,
            r#"<svg><style>@keyframes s{to{opacity:0}}rect{animation:s 1s infinite}</style></svg>"#,
            r#"<svg><style>@&#105;mport 'https://evil/x.css';</style></svg>"#,
            r#"<svg><rect fill="\75rl(https://evil/)"/></svg>"#,
            "<svg>\0<rect/></svg>",
            r#"<?xml version="1.0" encoding="UTF-16"?><svg/>"#,
        ] {
            assert!(check_logo(bad.as_bytes()).is_err(), "{bad}");
        }
        // ICO: the largest image; a PNG entry comes out as PNG
        let img = png(32, 32);
        let mut ico = vec![0, 0, 1, 0, 2, 0];
        for (side, len, off) in [(16u8, 4u32, 38u32), (32, img.len() as u32, 42)] {
            ico.extend_from_slice(&[side, side, 0, 0, 1, 0, 32, 0]);
            ico.extend_from_slice(&len.to_le_bytes());
            ico.extend_from_slice(&off.to_le_bytes());
        }
        ico.extend_from_slice(&[1, 2, 3, 4]);
        ico.extend_from_slice(&img);
        assert_eq!(check_favicon(&ico).unwrap(), LogoFile { mime: "image/png".into(), bytes: img });
        assert!(check_favicon(b"GIF89a").is_err());
    }
}
