//! Subscription metadata from the de-facto headers (and the same keys as `#key: value` lines at the top of a body).
//! Vendor headers that control the client (Happ `hide-settings`, `routing-enable`…) are ignored on purpose; Happ's
//! `routing` (provider routing) is read by the import (`import::happ`).

use base64::Engine as _;

use crate::model::{SubscriptionMeta, UnixSecs};

const ANNOUNCE_MAX: usize = 200;

/// Applies one `key: value` pair. Unknown keys are ignored.
fn apply(meta: &mut SubscriptionMeta, key: &str, value: &str) {
    let value = value.trim();
    match key.trim().to_ascii_lowercase().as_str() {
        "subscription-userinfo" => {
            for part in value.split(';') {
                let Some((k, v)) = part.split_once('=') else {
                    continue;
                };
                let n = v.trim().parse::<u64>().ok();
                match k.trim() {
                    "upload" => meta.upload = n,
                    "download" => meta.download = n,
                    "total" => meta.total = n,
                    "expire" => meta.expire = n.filter(|n| *n > 0).map(|n| UnixSecs(n as i64)),
                    _ => {}
                }
            }
        }
        "routing" => meta.happ_routing = Some(value.to_string()),
        "profile-update-interval" => {
            meta.update_interval_hours = value.parse().ok().filter(|h| *h > 0)
        }
        "profile-title" => meta.title = text(value),
        "content-disposition" if meta.title.is_none() => meta.title = filename(value),
        "profile-web-page-url" => meta.web_page_url = url(value),
        "support-url" => meta.support_url = url(value),
        "announce" => meta.announce = text(value).map(|a| a.chars().take(ANNOUNCE_MAX).collect()),
        _ => {}
    }
}

/// Plain text or `base64:…`.
fn text(v: &str) -> Option<String> {
    let s = match v.strip_prefix("base64:") {
        Some(b) => String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()?,
        )
        .ok()?,
        None => v.to_string(),
    };
    Some(s.trim().to_string()).filter(|s| !s.is_empty())
}

fn url(v: &str) -> Option<String> {
    (v.starts_with("https://") || v.starts_with("http://")).then(|| v.to_string())
}

/// `attachment; filename="x"` or `filename*=UTF-8''x`.
fn filename(v: &str) -> Option<String> {
    v.split(';').find_map(|p| {
        let p = p.trim();
        let raw = p
            .strip_prefix("filename*=")
            .map(|f| f.rsplit("''").next().unwrap_or(f))
            .or(p.strip_prefix("filename="))?;
        let decoded = percent_decode(raw.trim_matches('"'));
        Some(decoded).filter(|s| !s.is_empty())
    })
}

fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

pub fn from_headers(headers: &[(String, String)]) -> SubscriptionMeta {
    let mut meta = SubscriptionMeta::default();
    // content-disposition is only a fallback, so apply it last
    let (cd, rest): (Vec<_>, Vec<_>) = headers
        .iter()
        .partition(|(k, _)| k.eq_ignore_ascii_case("content-disposition"));
    for (k, v) in rest.into_iter().chain(cd) {
        apply(&mut meta, k, v);
    }
    meta
}

/// Reads leading `#key: value` lines; returns the metadata and the body without them. Body values never override headers.
pub fn split_body_meta(body: &str, headers: &mut SubscriptionMeta) -> String {
    let mut from_body = SubscriptionMeta::default();
    let mut rest = Vec::new();
    let mut in_header = true;
    for line in body.lines() {
        if in_header {
            if let Some((k, v)) = line
                .trim()
                .strip_prefix('#')
                .and_then(|l| l.split_once(':'))
            {
                if !k.contains("//") {
                    apply(&mut from_body, k, v);
                    continue;
                }
            }
            if !line.trim().is_empty() {
                in_header = false;
            }
        }
        rest.push(line);
    }
    macro_rules! fill {
        ($($f:ident),*) => { $( if headers.$f.is_none() { headers.$f = from_body.$f; } )* };
    }
    fill!(
        title,
        upload,
        download,
        total,
        expire,
        update_interval_hours,
        web_page_url,
        support_url,
        announce,
        happ_routing
    );
    rest.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(k: &str, v: &str) -> (String, String) {
        (k.into(), v.into())
    }

    #[test]
    fn headers() {
        let m = from_headers(&[
            h(
                "Subscription-Userinfo",
                "upload=24; total=1000; download=382; expire=1791617400",
            ),
            h("profile-update-interval", "12"),
            h("profile-title", "base64:8J+mikZveHk="),
            h("content-disposition", "attachment; filename=other"),
            h("support-url", "https://t.example/support"),
            h("hide-settings", "1"),
            h("routing", "happ://routing/onadd/xyz"),
        ]);
        assert_eq!(
            (m.upload, m.download, m.total),
            (Some(24), Some(382), Some(1000))
        );
        assert_eq!(m.expire, Some(UnixSecs(1791617400)));
        assert_eq!(m.update_interval_hours, Some(12));
        assert_eq!(m.title.as_deref(), Some("🦊Foxy"));
        assert_eq!(m.support_url.as_deref(), Some("https://t.example/support"));
    }

    #[test]
    fn filename_fallback_and_body_lines() {
        let mut m = from_headers(&[h(
            "content-disposition",
            "attachment; filename*=UTF-8''My%20Sub",
        )]);
        assert_eq!(m.title.as_deref(), Some("My Sub"));
        let rest = split_body_meta(
            "#announce: hi there\n#profile-title: ignored\nvless://a@b:1\n",
            &mut m,
        );
        assert_eq!(rest, "vless://a@b:1");
        assert_eq!(m.announce.as_deref(), Some("hi there"));
        assert_eq!(m.title.as_deref(), Some("My Sub"));
    }
}
