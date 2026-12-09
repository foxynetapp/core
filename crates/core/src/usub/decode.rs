//! Both USUB encodings into one normalised tree: an object per message with proto field names (snake_case), 64-bit
//! integers as numbers, enums as their names (unknown = absent), bytes as standard padded base64, maps as objects.
//! Unknown fields and vendor fields are dropped (§3.2, §7.1). A message with two members of one oneof becomes
//! `{"__invalid": "<reason>"}`, so the entry that holds it is skipped with a note (§3.2).

use std::collections::HashSet;
use std::fmt;

use base64::Engine as _;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::schema::{Msg, Ty, schema};

/// §8.7 hard limits.
pub const MAX_DEPTH: usize = 16;
pub const MAX_BODY: usize = 16 << 20;

pub const INVALID: &str = "__invalid";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject(pub String);

/// The bytes a binary body starts with (`format = "usub"`, §3.3).
pub const WIRE_MAGIC: &[u8] = &[0x0A, 0x04, b'u', b's', b'u', b'b'];

pub fn is_wire(body: &[u8]) -> bool {
    body.starts_with(WIRE_MAGIC)
}

// ---- JSON ----

/// Parses JSON refusing duplicate keys (§3.2) and nesting deeper than [`MAX_DEPTH`] (§8.7).
pub fn strict_json(body: &[u8]) -> Result<Value, Reject> {
    if body.len() > MAX_BODY {
        return Err(Reject("the body is larger than 16 MiB".into()));
    }
    let mut d = serde_json::Deserializer::from_slice(body);
    let v = Strict(0).deserialize(&mut d).map_err(|e| Reject(e.to_string()))?;
    d.end().map_err(|e| Reject(e.to_string()))?;
    Ok(v)
}

struct Strict(usize);

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(v).map(Value::Number).unwrap_or(Value::Null))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        if self.0 >= MAX_DEPTH {
            return Err(de::Error::custom("nested deeper than 16"));
        }
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(Strict(self.0 + 1))? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        if self.0 >= MAX_DEPTH {
            return Err(de::Error::custom("nested deeper than 16"));
        }
        let mut out = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(format!("duplicate key {k}")));
            }
            let v = a.next_value_seed(Strict(self.0 + 1))?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// A parsed JSON body (any key spelling, §3.2) as the normalised tree of message `msg`.
pub fn normalise_json(v: &Value, msg: &str) -> Value {
    json_msg(v, schema().msg(msg))
}

/// The zero value of a field: not set (§3.2), unless the field is `optional`.
fn is_zero(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(_) => false,
    }
}

fn json_msg(v: &Value, m: &Msg) -> Value {
    let Some(o) = v.as_object() else { return invalid("a message is not a JSON object".into()) };
    let mut out = Map::new();
    let mut oneofs: Vec<&str> = Vec::new();
    for (k, val) in o {
        // null = not set; unknown and vendor keys (`x…`) are ignored
        let Some(f) = m.by_key(k).filter(|_| !val.is_null()) else { continue };
        let wrong = || invalid(format!("`{k}` has the wrong JSON type"));
        let conv = if f.map {
            let Some(o) = val.as_object() else { return wrong() };
            let mut m = Map::new();
            for (k, v) in o {
                let Some(s) = v.as_str() else { return wrong() };
                m.insert(k.clone(), Value::String(s.to_string()));
            }
            Some(Value::Object(m))
        } else if f.repeated {
            let Some(a) = val.as_array() else { return wrong() };
            let mut items = Vec::new();
            for x in a {
                match json_scalar(x, &f.ty) {
                    Err(()) => return wrong(),
                    Ok(Some(v)) => items.push(v),
                    Ok(None) => {}
                }
            }
            Some(Value::Array(items))
        } else {
            match json_scalar(val, &f.ty) {
                Err(()) => return wrong(),
                Ok(v) => v,
            }
        };
        // a zero value is "not set", except for `optional` fields and messages (presence matters)
        let Some(conv) = conv.filter(|c| f.optional || matches!(f.ty, Ty::Msg(_)) && !f.repeated || !is_zero(c)) else { continue };
        if let Some(g) = &f.oneof {
            if oneofs.contains(&g.as_str()) {
                return invalid(format!("two members of the oneof `{g}`"));
            }
            oneofs.push(g);
        }
        out.insert(f.name.clone(), conv);
    }
    Value::Object(out)
}

fn invalid(why: String) -> Value {
    let mut o = Map::new();
    o.insert(INVALID.into(), why.into());
    Value::Object(o)
}

/// One JSON value of type `ty`: `Ok(None)` = not set (an unknown enum value), `Err` = the wrong type.
fn json_scalar(v: &Value, ty: &Ty) -> Result<Option<Value>, ()> {
    let num = |v: &Value| v.as_f64().or_else(|| v.as_str()?.trim().parse().ok());
    // integers come as numbers (integral floats too) or strings (64-bit, §3.2)
    let int = |v: &Value| -> Option<i128> {
        match v {
            Value::Number(n) => n.as_i64().map(i128::from).or(n.as_u64().map(i128::from)).or_else(|| {
                let f = n.as_f64()?;
                (f.fract() == 0.0 && f.abs() < 1.8e19).then_some(f as i128)
            }),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    };
    Ok(Some(match ty {
        Ty::Str => Value::String(v.as_str().ok_or(())?.to_string()),
        Ty::Bool => Value::Bool(v.as_bool().ok_or(())?),
        Ty::U32 => u32::try_from(int(v).ok_or(())?).map_err(|_| ())?.into(),
        Ty::U64 => u64::try_from(int(v).ok_or(())?).map_err(|_| ())?.into(),
        Ty::I32 => i32::try_from(int(v).ok_or(())?).map_err(|_| ())?.into(),
        Ty::Double => serde_json::Number::from_f64(num(v).ok_or(())?).map(Value::Number).ok_or(())?,
        Ty::Bytes => Value::String(std_b64(&b64_any(v.as_str().ok_or(())?).ok_or(())?)),
        Ty::Enum(e) => {
            let s = schema();
            let name = match v {
                Value::String(n) if s.enum_known(e, n) => n.clone(),
                Value::Number(_) => match s.enum_name(e, int(v).ok_or(())? as i64) {
                    Some(n) => n.to_string(),
                    None => return Ok(None),
                },
                // unknown name: unset, not a parse failure (§3.2)
                Value::String(_) => return Ok(None),
                _ => return Err(()),
            };
            Value::String(name)
        }
        Ty::Msg(m) => json_msg(v, schema().msg(m)),
    }))
}

/// Standard or URL-safe base64, padded or not (§3.2).
pub fn b64_any(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != '=').collect();
    let s = s.replace('-', "+").replace('_', "/");
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(s).ok()
}

fn std_b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

// ---- binary protobuf ----

pub fn wire(body: &[u8], msg: &str) -> Result<Value, Reject> {
    if body.len() > MAX_BODY {
        return Err(Reject("the body is larger than 16 MiB".into()));
    }
    wire_msg(body, schema().msg(msg), 1)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn varint(&mut self) -> Result<u64, Reject> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.b.get(self.at).ok_or_else(|| Reject("truncated varint".into()))?;
            self.at += 1;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(Reject("varint too long".into()))
    }
    fn take(&mut self, n: usize) -> Result<&[u8], Reject> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.b.len()).ok_or_else(|| Reject("truncated field".into()))?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
}

fn wire_msg(b: &[u8], m: &Msg, depth: usize) -> Result<Value, Reject> {
    if depth > MAX_DEPTH {
        return Err(Reject("nested deeper than 16".into()));
    }
    let mut r = Reader { b, at: 0 };
    let mut out = Map::new();
    let mut oneofs: Vec<String> = Vec::new();
    while r.at < b.len() {
        let key = r.varint()?;
        let num = u32::try_from(key >> 3).map_err(|_| Reject("field number out of range".into()))?;
        let wt = (key & 7) as u8;
        // the raw value, by wire type
        let (vint, bytes): (Option<u64>, Option<&[u8]>) = match wt {
            0 => (Some(r.varint()?), None),
            1 => (Some(u64::from_le_bytes(r.take(8)?.try_into().expect("8 bytes"))), None),
            5 => (Some(u64::from(u32::from_le_bytes(r.take(4)?.try_into().expect("4 bytes")))), None),
            2 => {
                let n = usize::try_from(r.varint()?).map_err(|_| Reject("length".into()))?;
                (None, Some(r.take(n)?))
            }
            _ => return Err(Reject(format!("wire type {wt}"))),
        };
        let Some(f) = m.by_num(num) else { continue }; // unknown and vendor fields
        let mut vals: Vec<Value> = Vec::new();
        match (&f.ty, vint, bytes) {
            _ if f.map => {
                let e = wire_msg(bytes.ok_or_else(|| Reject("map entry".into()))?, &map_entry(), depth + 1)?;
                let slot = out.entry(f.name.clone()).or_insert_with(|| Value::Object(Map::new()));
                if let (Some(k), Some(v)) = (e["key"].as_str(), e["value"].as_str()) {
                    slot[k] = v.into();
                }
                continue;
            }
            (Ty::Str, _, Some(s)) => vals.push(
                String::from_utf8(s.to_vec()).map_err(|_| Reject(format!("field {} isn't UTF-8", f.name)))?.into(),
            ),
            (Ty::Bytes, _, Some(s)) => vals.push(std_b64(s).into()),
            (Ty::Msg(n), _, Some(s)) => vals.push(wire_msg(s, schema().msg(n), depth + 1)?),
            (Ty::Str | Ty::Bytes | Ty::Msg(_), Some(_), None) => {
                return Err(Reject(format!("field {} has the wrong wire type", f.name)));
            }
            (ty, Some(v), None) => vals.extend(wire_scalar(ty, v)),
            // packed repeated scalars
            (ty, None, Some(s)) => {
                let mut pr = Reader { b: s, at: 0 };
                while pr.at < s.len() {
                    let v = match ty {
                        Ty::Double => u64::from_le_bytes(pr.take(8)?.try_into().expect("8 bytes")),
                        _ => pr.varint()?,
                    };
                    vals.extend(wire_scalar(ty, v));
                }
            }
            _ => return Err(Reject(format!("field {} has the wrong wire type", f.name))),
        }
        if let Some(g) = &f.oneof {
            if oneofs.iter().any(|o| o == g) && !out.contains_key(&f.name) {
                return Ok(invalid(format!("two members of the oneof `{g}`")));
            }
            oneofs.push(g.clone());
        }
        if f.repeated {
            let slot = out.entry(f.name.clone()).or_insert_with(|| Value::Array(Vec::new()));
            slot.as_array_mut().expect("array").extend(vals);
        } else if let Some(v) = vals.pop().filter(|v| f.optional || matches!(f.ty, Ty::Msg(_)) || !is_zero(v)) {
            // last one wins for a repeated singular field; sub-messages would merge, which panels never send
            out.insert(f.name.clone(), v);
        }
    }
    Ok(Value::Object(out))
}

fn map_entry() -> Msg {
    super::schema::parse("message E { string key = 1; string value = 2; }").messages.remove("E").expect("entry")
}

fn wire_scalar(ty: &Ty, v: u64) -> Option<Value> {
    Some(match ty {
        Ty::Bool => (v != 0).into(),
        Ty::U32 => (v as u32).into(),
        Ty::I32 => (v as i64 as i32).into(),
        Ty::U64 => v.into(),
        Ty::Double => serde_json::Number::from_f64(f64::from_bits(v)).map(Value::Number)?,
        Ty::Enum(e) => schema().enum_name(e, v as i64 as i32 as i64)?.into(),
        _ => return None,
    })
}

/// Field names in a normalised tree, for "seen" bookkeeping.
pub fn keys(v: &Value) -> HashSet<&str> {
    v.as_object().map(|o| o.keys().map(String::as_str).collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_rules() {
        assert!(strict_json(br#"{"a":1,"a":2}"#).is_err());
        let deep = "[".repeat(17) + &"]".repeat(17);
        assert!(strict_json(deep.as_bytes()).is_err());
        let v = strict_json(
            br#"{"format":"usub","version":1,"issuedAt":"1795000000","refresh_interval_secs":"600","xAcme":1,
                "limits":{"totalBytes":"107374182400"},"account":{"state":2},
                "announcement":{"level":"ANNOUNCEMENT_LEVEL_FROM_THE_FUTURE"},
                "signing":{"keys":["RkFLRS1FRDI1NTE5LVBVQkxJQy1LRVktMzItQllURVM"]}}"#,
        )
        .unwrap();
        let n = normalise_json(&v, "Subscription");
        assert_eq!(n["issued_at"], 1795000000u64);
        assert_eq!(n["refresh_interval_secs"], 600);
        assert!(n.get("xAcme").is_none());
        assert_eq!(n["limits"]["total_bytes"], 107374182400u64);
        assert_eq!(n["account"]["state"], "ACCOUNT_STATE_EXPIRED");
        assert!(n["announcement"].get("level").is_none());
        assert!(n["signing"]["keys"][0].as_str().unwrap().ends_with('='));
        let two = normalise_json(&json!({"id":"a","vless":{},"trojan":{}}), "Server");
        assert!(two.get(INVALID).is_some());
        let hdr = normalise_json(&json!({"headers":{"X-Token":"t"},"path":"/p"}), "WsTransport");
        assert_eq!(hdr["headers"]["X-Token"], "t");
    }

    fn put_len(out: &mut Vec<u8>, num: u32, b: &[u8]) {
        out.push(((num << 3) | 2) as u8);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }

    #[test]
    fn wire_basics() {
        // Subscription { format: "usub", version: 1, servers { items { id: "a", vless { address: "h", port: 443 } } } }
        let mut vless = Vec::new();
        put_len(&mut vless, 1, b"h");
        vless.extend([2 << 3, 0xBB, 0x03]);
        let mut server = Vec::new();
        put_len(&mut server, 1, b"a");
        put_len(&mut server, 21, &vless[..]);
        let server = {
            // field 21 needs a two-byte key
            let mut s = Vec::new();
            put_len(&mut s, 1, b"a");
            s.extend([0xAA, 0x01, vless.len() as u8]);
            s.extend(&vless);
            s
        };
        let mut servers = Vec::new();
        put_len(&mut servers, 1, &server);
        let mut body = WIRE_MAGIC.to_vec();
        body.extend([2 << 3, 1]);
        body.extend([0xA2, 0x01, servers.len() as u8]);
        body.extend(&servers);
        assert!(is_wire(&body));
        let v = wire(&body, "Subscription").unwrap();
        assert_eq!(v["format"], "usub");
        assert_eq!(v["version"], 1);
        assert_eq!(v["servers"]["items"][0]["vless"]["port"], 443);
        assert_eq!(v["servers"]["items"][0]["vless"]["address"], "h");
    }
}
