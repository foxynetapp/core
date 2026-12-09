//! Share-link helpers shared by modules: `scheme://user@host:port/path?query#name` and lenient base64.

use base64::Engine as _;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

use crate::{ModuleError, Result};

/// A parsed `scheme://user@host:port/path?query#fragment` link, all parts percent-decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLink {
    pub scheme: String,
    pub user: String,
    pub password: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub fragment: Option<String>,
}

impl ShareLink {
    pub fn parse(link: &str) -> Result<Self> {
        let url = url::Url::parse(link.trim())
            .map_err(|e| ModuleError::invalid("link", e.to_string()))?;
        let host = match url.host() {
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            Some(h) => decode(&h.to_string()),
            None => return Err(ModuleError::invalid("host", "missing")),
        };
        Ok(Self {
            scheme: url.scheme().to_ascii_lowercase(),
            user: decode(url.username()),
            password: url.password().map(decode),
            host,
            port: url.port(),
            path: decode(url.path()),
            query: url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
            fragment: url.fragment().map(decode).filter(|f| !f.is_empty()),
        })
    }

    /// First value of a query parameter, empty values treated as absent.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    }

    pub fn require_port(&self) -> Result<u16> {
        self.port
            .ok_or_else(|| ModuleError::invalid("port", "missing"))
    }
}

fn decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// Characters left unescaped in link components (RFC 3986 unreserved).
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub fn encode(s: &str) -> String {
    utf8_percent_encode(s, COMPONENT).to_string()
}

/// Builds a share link; query parameters keep insertion order.
#[derive(Debug, Clone)]
pub struct LinkBuilder {
    base: String,
    query: Vec<(String, String)>,
}

impl LinkBuilder {
    pub fn new(scheme: &str, user: &str, host: &str, port: u16) -> Self {
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        Self {
            base: format!("{scheme}://{}@{host}:{port}", encode(user)),
            query: Vec::new(),
        }
    }

    pub fn param(mut self, key: &str, value: impl Into<String>) -> Self {
        let value = value.into();
        if !value.is_empty() {
            self.query.push((key.to_string(), value));
        }
        self
    }

    pub fn param_opt(self, key: &str, value: Option<impl Into<String>>) -> Self {
        match value {
            Some(v) => self.param(key, v),
            None => self,
        }
    }

    pub fn build(self, name: &str) -> String {
        let mut out = self.base;
        if !self.query.is_empty() {
            out.push('?');
            let q: Vec<String> = self
                .query
                .iter()
                .map(|(k, v)| format!("{k}={}", encode(v)))
                .collect();
            out.push_str(&q.join("&"));
        }
        if !name.is_empty() {
            out.push('#');
            out.push_str(&encode(name));
        }
        out
    }
}

/// Decodes standard or URL-safe base64, with or without padding, ignoring whitespace.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let clean = clean.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(clean)
        .or_else(|_| URL_SAFE_NO_PAD.decode(clean))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_rebuilds() {
        let l =
            ShareLink::parse("vless://a%40b@[2001:db8::1]:443?type=ws&path=%2Fx%3Fy#My%20Server")
                .unwrap();
        assert_eq!(l.user, "a@b");
        assert_eq!(l.host, "2001:db8::1");
        assert_eq!(l.port, Some(443));
        assert_eq!(l.get("path"), Some("/x?y"));
        assert_eq!(l.fragment.as_deref(), Some("My Server"));
        let back = LinkBuilder::new("vless", "a@b", "2001:db8::1", 443)
            .param("path", "/x?y")
            .build("My Server");
        assert_eq!(
            back,
            "vless://a%40b@[2001:db8::1]:443?path=%2Fx%3Fy#My%20Server"
        );
    }

    #[test]
    fn base64_variants() {
        assert_eq!(base64_decode("aGk=").unwrap(), b"hi");
        assert_eq!(base64_decode("aGk").unwrap(), b"hi");
        assert_eq!(base64_decode("-_8\n").unwrap(), vec![0xfb, 0xff]);
    }
}
