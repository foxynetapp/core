//! The USUB schema, read from the vendored `usub.proto` (the standard's single source of truth) on first use. Only
//! what decoding needs: messages with their fields (number, proto and JSON names, type, repeated/map/oneof) and
//! enums. No protoc, no generated code: a new revision of the standard is a new copy of the file.

use std::collections::HashMap;
use std::sync::OnceLock;

pub const PROTO: &str = include_str!("usub.proto");

#[derive(Debug, Clone, PartialEq)]
pub enum Ty {
    Str,
    Bytes,
    Bool,
    U32,
    I32,
    U64,
    Double,
    Enum(String),
    Msg(String),
}

#[derive(Debug, Clone)]
pub struct Field {
    pub num: u32,
    pub name: String,
    /// lowerCamelCase, the proto3 JSON name.
    pub json: String,
    pub ty: Ty,
    pub repeated: bool,
    /// `map<string, string>`: a JSON object, on the wire repeated entries {1: key, 2: value}.
    pub map: bool,
    pub oneof: Option<String>,
    /// proto3 `optional`: zero is a real value.
    pub optional: bool,
}

#[derive(Debug, Default)]
pub struct Msg {
    pub fields: Vec<Field>,
}

impl Msg {
    pub fn by_num(&self, n: u32) -> Option<&Field> {
        self.fields.iter().find(|f| f.num == n)
    }
    /// A JSON key: the lowerCamelCase name or the proto name (both accepted, §3.2).
    pub fn by_key(&self, k: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.json == k || f.name == k)
    }
}

#[derive(Debug, Default)]
pub struct Schema {
    pub messages: HashMap<String, Msg>,
    /// Enum name -> (value name, number).
    pub enums: HashMap<String, Vec<(String, i64)>>,
}

impl Schema {
    pub fn msg(&self, name: &str) -> &Msg {
        self.messages.get(name).unwrap_or_else(|| panic!("usub.proto has no message {name}"))
    }
    pub fn enum_name(&self, e: &str, n: i64) -> Option<&str> {
        self.enums.get(e)?.iter().find(|(_, v)| *v == n).map(|(k, _)| k.as_str())
    }
    pub fn enum_known(&self, e: &str, name: &str) -> bool {
        self.enums.get(e).is_some_and(|v| v.iter().any(|(k, _)| k == name))
    }
}

pub fn schema() -> &'static Schema {
    static S: OnceLock<Schema> = OnceLock::new();
    S.get_or_init(|| parse(PROTO))
}

fn camel(s: &str) -> String {
    let mut out = String::new();
    let mut up = false;
    for c in s.chars() {
        if c == '_' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn tokens(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in src.lines() {
        let line = line.split("//").next().unwrap_or_default();
        let mut cur = String::new();
        for c in line.chars() {
            if c.is_whitespace() || "{}=;<>,".contains(c) {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                if !c.is_whitespace() {
                    out.push(c.to_string());
                }
            } else {
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    out
}

/// The subset of proto3 that `usub.proto` uses: top-level messages and enums, oneofs, maps, `repeated`,
/// `optional`, `reserved`. Panics on anything else (a test reads the vendored file).
pub fn parse(src: &str) -> Schema {
    let t = tokens(src);
    let mut s = Schema::default();
    let mut i = 0;
    let scalar = |ty: &str| match ty {
        "string" => Some(Ty::Str),
        "bytes" => Some(Ty::Bytes),
        "bool" => Some(Ty::Bool),
        "uint32" => Some(Ty::U32),
        "int32" => Some(Ty::I32),
        "uint64" => Some(Ty::U64),
        "double" => Some(Ty::Double),
        _ => None,
    };
    let mut types: Vec<(String, bool)> = Vec::new(); // (name, is_enum), to resolve field types afterwards
    let mut raw: Vec<(String, Vec<(Field, String)>)> = Vec::new();
    while i < t.len() {
        match t[i].as_str() {
            "syntax" | "package" | "option" | "import" => {
                while t[i] != ";" {
                    i += 1;
                }
                i += 1;
            }
            "enum" => {
                let name = t[i + 1].clone();
                i += 3;
                let mut vals = Vec::new();
                while t[i] != "}" {
                    if t[i] == "reserved" {
                        while t[i] != ";" {
                            i += 1;
                        }
                    } else {
                        vals.push((t[i].clone(), t[i + 2].parse().expect("enum number")));
                        i += 3;
                    }
                    i += 1;
                }
                i += 1;
                types.push((name.clone(), true));
                s.enums.insert(name, vals);
            }
            "message" => {
                let name = t[i + 1].clone();
                i += 3;
                let mut fields = Vec::new();
                let mut oneof: Option<String> = None;
                loop {
                    match t[i].as_str() {
                        "}" if oneof.is_some() => {
                            oneof = None;
                            i += 1;
                        }
                        "}" => {
                            i += 1;
                            break;
                        }
                        "reserved" => {
                            while t[i] != ";" {
                                i += 1;
                            }
                            i += 1;
                        }
                        "oneof" => {
                            oneof = Some(t[i + 1].clone());
                            i += 3;
                        }
                        _ => {
                            let (mut repeated, mut optional) = (false, false);
                            if t[i] == "repeated" {
                                repeated = true;
                                i += 1;
                            } else if t[i] == "optional" {
                                optional = true;
                                i += 1;
                            }
                            let (ty, map) = if t[i] == "map" {
                                // map < K , V >
                                i += 6;
                                ("string".to_string(), true)
                            } else {
                                i += 1;
                                (t[i - 1].clone(), false)
                            };
                            let fname = t[i].clone();
                            let num: u32 = t[i + 2].parse().expect("field number");
                            i += 4;
                            fields.push((
                                Field {
                                    num,
                                    json: camel(&fname),
                                    name: fname,
                                    ty: Ty::Str,
                                    repeated: repeated || map,
                                    map,
                                    oneof: oneof.clone(),
                                    optional,
                                },
                                ty,
                            ));
                        }
                    }
                }
                types.push((name.clone(), false));
                raw.push((name, fields));
            }
            other => panic!("usub.proto: unexpected token {other}"),
        }
    }
    for (name, fields) in raw {
        let fields = fields
            .into_iter()
            .map(|(mut f, ty)| {
                f.ty = scalar(&ty).unwrap_or_else(|| match types.iter().find(|(n, _)| *n == ty) {
                    Some((_, true)) => Ty::Enum(ty.clone()),
                    Some((_, false)) => Ty::Msg(ty.clone()),
                    None => panic!("usub.proto: unknown type {ty}"),
                });
                f
            })
            .collect();
        s.messages.insert(name, Msg { fields });
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendored_proto_reads() {
        let s = schema();
        let server = s.msg("Server");
        assert_eq!(server.by_num(21).unwrap().name, "vless");
        assert_eq!(server.by_num(45).unwrap().ty, Ty::Msg("Tailcat".into()));
        assert_eq!(server.by_key("vless").unwrap().oneof.as_deref(), Some("config"));
        let ws = s.msg("WsTransport");
        assert!(ws.by_key("headers").unwrap().map);
        assert_eq!(s.msg("Display").by_key("exitCountry").unwrap().name, "exit_country");
        assert_eq!(s.enum_name("Status", 3), Some("STATUS_MAINTENANCE"));
        // 25 protocols plus the balancer
        assert_eq!(server.fields.iter().filter(|f| f.oneof.as_deref() == Some("config")).count(), 26);
    }
}
