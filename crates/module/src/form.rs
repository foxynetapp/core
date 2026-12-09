//! Declarative form schemas. Shells render them with one generic renderer and check the per-field rules
//! (required, range, pattern, length) instantly; cross-field rules come from `validate()`.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FormSchema {
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Section {
    pub id: &'static str,
    /// Fluent message id.
    pub label: &'static str,
    pub fields: Vec<Field>,
    /// Shown only when this condition holds.
    pub visible_when: Option<When>,
    /// Inline on its parent page, or a drill-down row that opens its own page.
    pub layout: Layout,
    /// The upstream documentation for these settings.
    pub reference: Option<Reference>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Layout {
    Inline,
    Page,
}

/// A documentation link. label names the upstream document (a product name, not translated).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reference {
    pub label: &'static str,
    pub url: &'static str,
}

/// A value the shell can fill on request. Core does the work (see oxy_core::keygen); shells pass random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Generate {
    /// A random UUID (v4).
    Uuid,
    /// An X25519 private key (base64); the shell shows the derived public key, read-only and copyable.
    KeyPair,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Field {
    /// JSON pointer into the module data document, e.g. `/stream/security/sni`.
    pub key: &'static str,
    /// Fluent message id.
    pub label: &'static str,
    pub kind: FieldKind,
    pub required: bool,
    pub visible_when: Option<When>,
    /// Fluent message id of a one-line hint under the field.
    pub hint: Option<&'static str>,
    pub generate: Option<Generate>,
    /// Fluent message id of a heading the shell draws above this field.
    pub heading: Option<&'static str>,
    /// Fluent message id of the empty field's placeholder (what an empty value means).
    pub placeholder: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum FieldKind {
    Text {
        pattern: Option<&'static str>,
        max_len: Option<u32>,
    },
    /// Masked in the UI, redacted from logs.
    Secret,
    Integer {
        min: i64,
        max: i64,
    },
    Toggle,
    Choice(Vec<Choice>),
    /// A list of strings (addresses, ALPN…).
    TextList,
    /// A drill-down sub-page.
    Page(Vec<Section>),
    /// A list of records (OpenVPN remotes). The value is an array of objects; item field keys are pointers into
    /// one item (/host).
    List(Vec<Field>),
    /// Several of a fixed set (Xray `destOverride`): the value is an array of the picked `value`s.
    Flags(Vec<Choice>),
    /// Another stored server, by id (an integer; absent = none). The shell lists the user's servers whose protocol
    /// is one of `protocols`, never the server being edited. Core follows it at connect (Xray `dialerProxy`).
    Server { protocols: Vec<&'static str> },
    /// Routing rules (foxy_core::routing::Rule as JSON): each rule matches one kind of value and takes an action.
    Rules {
        matchers: Vec<Choice>,
        actions: Vec<Choice>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Choice {
    pub value: &'static str,
    /// Fluent message id.
    pub label: &'static str,
}

/// Visible when the value at `key` is one of `any_of`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct When {
    pub key: &'static str,
    pub any_of: &'static [&'static str],
}

impl Section {
    pub fn new(id: &'static str, label: &'static str, fields: Vec<Field>) -> Self {
        Self {
            id,
            label,
            fields,
            visible_when: None,
            layout: Layout::Inline,
            reference: None,
        }
    }
    pub fn when(mut self, key: &'static str, any_of: &'static [&'static str]) -> Self {
        self.visible_when = Some(When { key, any_of });
        self
    }
    /// A drill-down row instead of inline fields.
    pub fn page(mut self) -> Self {
        self.layout = Layout::Page;
        self
    }
    pub fn reference(mut self, label: &'static str, url: &'static str) -> Self {
        self.reference = Some(Reference { label, url });
        self
    }
}

impl Field {
    pub fn new(key: &'static str, label: &'static str, kind: FieldKind) -> Self {
        Self {
            key,
            label,
            kind,
            required: false,
            visible_when: None,
            hint: None,
            generate: None,
            heading: None,
            placeholder: None,
        }
    }
    pub fn hint(mut self, id: &'static str) -> Self {
        self.hint = Some(id);
        self
    }
    pub fn placeholder(mut self, id: &'static str) -> Self {
        self.placeholder = Some(id);
        self
    }
    pub fn heading(mut self, id: &'static str) -> Self {
        self.heading = Some(id);
        self
    }
    pub fn generate(mut self, g: Generate) -> Self {
        self.generate = Some(g);
        self
    }
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }
    pub fn when(mut self, key: &'static str, any_of: &'static [&'static str]) -> Self {
        self.visible_when = Some(When { key, any_of });
        self
    }
}

impl FieldKind {
    pub fn text() -> Self {
        Self::Text {
            pattern: None,
            max_len: None,
        }
    }
    pub fn port() -> Self {
        Self::Integer { min: 1, max: 65535 }
    }
}

impl FormSchema {
    /// Every field, sub-pages included, depth first.
    pub fn fields(&self) -> Vec<&Field> {
        fn walk<'a>(sections: &'a [Section], out: &mut Vec<&'a Field>) {
            for f in sections.iter().flat_map(|s| &s.fields) {
                out.push(f);
                if let FieldKind::Page(sub) = &f.kind {
                    walk(sub, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.sections, &mut out);
        out
    }
}
