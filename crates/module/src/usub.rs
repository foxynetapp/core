//! Taking USUB fields out of a server config. Every field a module reads is taken; [`Cfg::finish`] refuses the
//! server when anything is left, so an option the module can't honour is reported, never dropped (USUB §4.3).

use serde_json::{Map, Value};

use crate::{ModuleError, Result};

/// A USUB message being mapped. `path` names it in messages (`stream.tls`).
#[derive(Debug, Clone)]
pub struct Cfg {
    v: Map<String, Value>,
    path: String,
}

impl Cfg {
    pub fn new(v: &Value) -> Self {
        Self::at(v.clone(), "")
    }

    fn at(v: Value, path: &str) -> Self {
        Self { v: match v { Value::Object(o) => o, _ => Map::new() }, path: path.into() }
    }

    fn name(&self, k: &str) -> String {
        if self.path.is_empty() { k.into() } else { format!("{}.{k}", self.path) }
    }

    pub fn has(&self, k: &str) -> bool {
        self.v.contains_key(k)
    }

    pub fn raw(&mut self, k: &str) -> Option<Value> {
        self.v.remove(k)
    }

    pub fn str(&mut self, k: &str) -> String {
        self.v.remove(k).and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
    }

    pub fn opt_str(&mut self, k: &str) -> Option<String> {
        Some(self.str(k)).filter(|s| !s.is_empty())
    }

    pub fn u64(&mut self, k: &str) -> u64 {
        self.v.remove(k).and_then(|v| v.as_u64()).unwrap_or(0)
    }

    pub fn opt_u64(&mut self, k: &str) -> Option<u64> {
        self.v.remove(k).and_then(|v| v.as_u64())
    }

    pub fn u32(&mut self, k: &str) -> u32 {
        self.u64(k) as u32
    }

    pub fn i64(&mut self, k: &str) -> Option<i64> {
        self.v.remove(k).and_then(|v| v.as_i64())
    }

    pub fn f64(&mut self, k: &str) -> Option<f64> {
        self.v.remove(k).and_then(|v| v.as_f64())
    }

    pub fn bool(&mut self, k: &str) -> bool {
        self.v.remove(k).and_then(|v| v.as_bool()).unwrap_or(false)
    }

    pub fn opt_bool(&mut self, k: &str) -> Option<bool> {
        self.v.remove(k).and_then(|v| v.as_bool())
    }

    pub fn strs(&mut self, k: &str) -> Vec<String> {
        self.v
            .remove(k)
            .and_then(|v| v.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()))
            .unwrap_or_default()
    }

    pub fn map(&mut self, k: &str) -> std::collections::BTreeMap<String, String> {
        self.v
            .remove(k)
            .and_then(|v| v.as_object().map(|o| o.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect()))
            .unwrap_or_default()
    }

    /// A required string.
    pub fn need(&mut self, k: &str) -> Result<String> {
        let name = self.name(k);
        self.opt_str(k).ok_or_else(|| ModuleError::invalid(name, "required"))
    }

    /// A required port (1–65535).
    pub fn port(&mut self, k: &str) -> Result<u16> {
        let name = self.name(k);
        u16::try_from(self.u64(k)).ok().filter(|p| *p != 0).ok_or_else(|| ModuleError::invalid(name, "missing or out of range"))
    }

    /// A port with a default.
    pub fn port_or(&mut self, k: &str, default: u16) -> Result<u16> {
        match self.u64(k) {
            0 => Ok(default),
            p => u16::try_from(p).map_err(|_| ModuleError::invalid(self.name(k), "out of range")),
        }
    }

    /// A sub-message, when present.
    pub fn msg(&mut self, k: &str) -> Option<Cfg> {
        let path = self.name(k);
        self.v.remove(k).map(|v| Cfg::at(v, &path))
    }

    /// Repeated sub-messages.
    pub fn msgs(&mut self, k: &str) -> Vec<Cfg> {
        let path = self.name(k);
        match self.v.remove(k) {
            Some(Value::Array(a)) => a.into_iter().enumerate().map(|(i, v)| Cfg::at(v, &format!("{path}[{i}]"))).collect(),
            _ => Vec::new(),
        }
    }

    /// Refuses the server when a field is left: the module can't honour it.
    pub fn finish(self) -> Result<()> {
        match self.v.keys().next() {
            None => Ok(()),
            Some(k) => Err(ModuleError::Unsupported(format!("USUB option {} (not supported by this app yet)", self.name(k)))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn leftovers_refuse() {
        let mut c = Cfg::new(&json!({ "address": "h", "port": 443, "stream": { "kcp": { "mtu": 1350 } } }));
        assert_eq!(c.need("address").unwrap(), "h");
        assert_eq!(c.port("port").unwrap(), 443);
        let mut s = c.msg("stream").unwrap();
        assert!(c.finish().is_ok());
        let _ = s.msg("kcp").unwrap();
        assert!(s.clone().finish().is_ok());
        let mut t = Cfg::new(&json!({ "x": 1 }));
        assert!(t.msg("y").is_none());
        assert!(matches!(t.finish(), Err(ModuleError::Unsupported(m)) if m.contains("x")));
    }
}
