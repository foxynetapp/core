//! The desktop tray menu: what it holds in each state, decided once here so every platform with a tray or menu bar
//! shows the same menu. The shell maps [`TrayMenu`] to its native menu (and escapes what its toolkit needs, such as
//! muda's `&`) and runs the [`TrayAction`] of a clicked item. The text is English only.

use serde::{Deserialize, Serialize};

/// Servers listed in one group's submenu before `More… (n)`.
pub const GROUP_SERVERS_MAX: usize = 15;
/// Group submenus under Servers before `More groups…`.
pub const GROUPS_MAX: usize = 20;
/// Characters of a name before it is cut with `…`.
pub const NAME_MAX: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TrayState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    /// A failed attempt (its kill-switch block may still be up).
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrayServer {
    pub id: String,
    pub name: String,
    /// The protocol's display name ("SSTP").
    pub protocol: String,
    /// ISO 3166-1 alpha-2 (any case); empty when unknown.
    pub country: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrayGroup {
    pub id: String,
    pub name: String,
    pub subscription: bool,
    pub servers: Vec<TrayServer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrayInput {
    pub state: TrayState,
    /// The session's server while one runs (Connecting, Connected, Error).
    pub live: Option<String>,
    /// What Connect uses next.
    pub selected: Option<String>,
    /// In the app's order.
    pub groups: Vec<TrayGroup>,
    /// Server ids, newest first ([`crate::Core::recent`]).
    pub recent: Vec<String>,
    /// The subscription group being updated.
    pub updating: Option<String>,
    /// The panel window is shown.
    pub visible: bool,
    /// The connected server's last measured latency.
    pub latency_ms: Option<u32>,
}

/// What a click does. Serialised, it is the native item's id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrayAction {
    Connect(String),
    /// Also Cancel while connecting, and lifting a failed attempt's block.
    Disconnect,
    UpdateSubscription(String),
    /// The panel's server sheet on this group.
    OpenGroup(String),
    /// The panel's server sheet.
    OpenServers,
    /// The panel's Add sheet.
    AddServer,
    /// Add › Paste with the clipboard's text: its import preview.
    Paste,
    SpeedTest,
    ViewLogs,
    ExportLogs,
    LogsFolder,
    Settings,
    ToggleWindow,
    /// `disconnect`: end the session first, and quit only once it has ended.
    Quit { disconnect: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrayEntry {
    pub label: String,
    pub enabled: bool,
    /// Shown with a check mark (and no flag).
    pub checked: bool,
    /// A lowercase country code whose flag is the item's icon.
    pub flag: Option<String>,
    /// None: a label (the status line, a section heading).
    pub action: Option<TrayAction>,
}

impl TrayEntry {
    /// The label with the flag as an emoji before the server's name, for menus that can't show item icons.
    pub fn text(&self) -> String {
        match &self.flag {
            Some(f) => self.label.replacen(" • ", &format!(" • {} ", emoji(f)), 1),
            None => self.label.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayItem {
    Entry(TrayEntry),
    Separator,
    Submenu { label: String, items: Vec<TrayItem> },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrayMenu {
    pub items: Vec<TrayItem>,
    /// Plain text (flags as emoji), the server last; where the platform shows tooltips.
    pub tooltip: String,
    /// The icon's status dot.
    pub state: TrayState,
}

/// The menu for this state. Rebuild it on a state or catalog change only: it compares equal when nothing it shows
/// changed.
pub fn menu(i: &TrayInput) -> TrayMenu {
    let servers = || i.groups.iter().flat_map(|g| &g.servers);
    let find = |id: &Option<String>| id.as_ref().and_then(|id| servers().find(|s| &s.id == id));
    let live = i.state != TrayState::Disconnected;
    // what the tray describes: the session's server while one runs, else the selection
    let shown = if live { find(&i.live) } else { find(&i.selected) };
    let any = servers().next().is_some();

    let status = |name: &dyn Fn(&TrayServer) -> String| match (i.state, shown) {
        (TrayState::Disconnected, _) if !any => "No servers".to_string(),
        (TrayState::Disconnected, _) => "Not connected".to_string(),
        (TrayState::Connecting, Some(s)) => format!("Connecting · {}", name(s)),
        (TrayState::Connecting, None) => "Connecting".to_string(),
        (TrayState::Connected, Some(s)) => format!("Connected · {}", name(s)),
        (TrayState::Connected, None) => "Connected".to_string(),
        (TrayState::Error, Some(s)) => format!("Couldn't connect · {}", name(s)),
        (TrayState::Error, None) => "Couldn't connect".to_string(),
    };

    let mut items = Vec::new();
    let flag_of = |s: Option<&TrayServer>| s.and_then(|s| code(&s.country));
    let status_flag = if live { flag_of(shown) } else { None };
    items.push(TrayItem::Entry(TrayEntry { label: status(&label), flag: status_flag, ..Default::default() }));
    let main = match (i.state, shown) {
        (TrayState::Connected, Some(s)) => (format!("Disconnect from {}", label(s)), flag_of(Some(s)), TrayAction::Disconnect),
        (TrayState::Connected, None) => ("Disconnect".into(), None, TrayAction::Disconnect),
        (TrayState::Connecting, _) => ("Cancel".into(), None, TrayAction::Disconnect),
        (TrayState::Error, Some(s)) => (format!("Retry {}", label(s)), flag_of(Some(s)), TrayAction::Connect(s.id.clone())),
        // a block with no server behind it: Disconnect lifts it
        (TrayState::Error, None) => ("Disconnect".into(), None, TrayAction::Disconnect),
        (TrayState::Disconnected, Some(s)) => (format!("Connect to {}", label(s)), flag_of(Some(s)), TrayAction::Connect(s.id.clone())),
        (TrayState::Disconnected, None) => ("Add server…".into(), None, TrayAction::AddServer),
    };
    items.push(entry(main.0, main.1, main.2));
    items.push(TrayItem::Separator);

    if any {
        let checked = shown.map(|s| s.id.as_str());
        let mut sub = Vec::new();
        let recent: Vec<&TrayServer> = i.recent.iter().filter_map(|id| servers().find(|s| &s.id == id)).take(crate::api::RECENT_MAX).collect();
        if !recent.is_empty() {
            sub.push(heading("Recent"));
            sub.extend(recent.into_iter().map(|s| server(s, checked)));
            sub.push(TrayItem::Separator);
        }
        let groups: Vec<&TrayGroup> = i.groups.iter().filter(|g| g.subscription || !g.servers.is_empty()).collect();
        if let [g] = groups[..] {
            sub.extend(group_items(g, i, checked));
        } else {
            for g in groups.iter().take(GROUPS_MAX) {
                sub.push(TrayItem::Submenu { label: format!("{} · {}", clean(&g.name), g.servers.len()), items: group_items(g, i, checked) });
            }
            if groups.len() > GROUPS_MAX {
                sub.push(entry("More groups…".into(), None, TrayAction::OpenServers));
            }
        }
        sub.push(entry("All servers…".into(), None, TrayAction::OpenServers));
        items.push(TrayItem::Submenu { label: "Servers".into(), items: sub });
        items.push(TrayItem::Separator);
    }

    items.push(entry("Add from clipboard".into(), None, TrayAction::Paste));
    items.push(entry("Speed test".into(), None, TrayAction::SpeedTest));
    items.push(TrayItem::Submenu {
        label: "Logs".into(),
        items: vec![
            entry("View logs".into(), None, TrayAction::ViewLogs),
            entry("Export logs…".into(), None, TrayAction::ExportLogs),
            entry("Open logs folder".into(), None, TrayAction::LogsFolder),
        ],
    });
    items.push(entry("Settings…".into(), None, TrayAction::Settings));
    items.push(TrayItem::Separator);
    items.push(entry(if i.visible { "Hide Foxy" } else { "Show Foxy" }.into(), None, TrayAction::ToggleWindow));
    items.push(entry(if live { "Disconnect and quit" } else { "Quit Foxy" }.into(), None, TrayAction::Quit { disconnect: live }));

    // the latency goes before the server: tooltips ignore bidi marks, so nothing may follow a right-to-left name
    let tooltip = match (i.state, shown, i.latency_ms) {
        (TrayState::Connected, Some(s), Some(ms)) => format!("Foxy · Connected · {ms} ms · {}", text_label(s)),
        _ => format!("Foxy · {}", status(&text_label)),
    };
    TrayMenu { items, tooltip, state: i.state }
}

fn group_items(g: &TrayGroup, i: &TrayInput, checked: Option<&str>) -> Vec<TrayItem> {
    let mut v = Vec::new();
    if g.subscription {
        v.push(TrayItem::Entry(TrayEntry {
            label: "Update subscription".into(),
            enabled: i.updating.as_ref() != Some(&g.id),
            action: Some(TrayAction::UpdateSubscription(g.id.clone())),
            ..Default::default()
        }));
        if !g.servers.is_empty() {
            v.push(TrayItem::Separator);
        }
    }
    v.extend(g.servers.iter().take(GROUP_SERVERS_MAX).map(|s| server(s, checked)));
    if g.servers.len() > GROUP_SERVERS_MAX {
        v.push(entry(format!("More… ({})", g.servers.len() - GROUP_SERVERS_MAX), None, TrayAction::OpenGroup(g.id.clone())));
    }
    v
}

fn server(s: &TrayServer, checked: Option<&str>) -> TrayItem {
    let on = checked == Some(s.id.as_str());
    TrayItem::Entry(TrayEntry {
        label: label(s),
        enabled: true,
        checked: on,
        flag: if on { None } else { code(&s.country) },
        action: Some(TrayAction::Connect(s.id.clone())),
    })
}

fn entry(label: String, flag: Option<String>, action: TrayAction) -> TrayItem {
    TrayItem::Entry(TrayEntry { label, enabled: true, flag, action: Some(action), ..Default::default() })
}

fn heading(label: &str) -> TrayItem {
    TrayItem::Entry(TrayEntry { label: label.into(), ..Default::default() })
}

/// "SSTP • Germany 2" (the flag is the item's icon).
fn label(s: &TrayServer) -> String {
    format!("{} • {}", s.protocol, clean(&s.name))
}

/// "SSTP • 🇩🇪 Germany 2", for plain text.
fn text_label(s: &TrayServer) -> String {
    match code(&s.country).map(|c| emoji(&c)) {
        Some(f) => format!("{} • {f} {}", s.protocol, clean(&s.name)),
        None => label(s),
    }
}

/// A two-letter country code, lowercase.
fn code(c: &str) -> Option<String> {
    (c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic())).then(|| c.to_ascii_lowercase())
}

/// The flag emoji: the code's regional indicator letters.
fn emoji(code: &str) -> String {
    code.chars().filter_map(|c| char::from_u32(0x1F1E6 + (c.to_ascii_uppercase() as u32 - 'A' as u32))).collect()
}

/// A name from a server or a provider, safe in one menu line: no control or bidi formatting characters, at most
/// [`NAME_MAX`] characters, and embedded in its own direction (its first strong character's) so a right-to-left name
/// can't reorder the text around it. Embedding, not isolates: Windows menus draw U+2066..U+2069 as boxes.
pub fn clean(name: &str) -> String {
    let t: String = name
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
        .collect();
    let t = t.trim();
    let t = if t.chars().count() > NAME_MAX { format!("{}…", t.chars().take(NAME_MAX - 1).collect::<String>().trim_end()) } else { t.to_string() };
    let rtl = t.chars().find(|c| c.is_alphabetic()).is_some_and(is_rtl);
    format!("{}{t}\u{202C}", if rtl { '\u{202B}' } else { '\u{202A}' })
}

/// A right-to-left script's letter (Hebrew, Arabic, Syriac, Thaana, NKo and their presentation forms).
fn is_rtl(c: char) -> bool {
    matches!(c, '\u{0590}'..='\u{08FF}' | '\u{FB1D}'..='\u{FDFF}' | '\u{FE70}'..='\u{FEFF}' | '\u{10800}'..='\u{10FFF}' | '\u{1E800}'..='\u{1EFFF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn srv(id: &str, name: &str) -> TrayServer {
        TrayServer { id: id.into(), name: name.into(), protocol: "SSTP".into(), country: "DE".into() }
    }

    fn grp(id: &str, sub: bool, n: usize) -> TrayGroup {
        TrayGroup { id: id.into(), name: format!("G{id}"), subscription: sub, servers: (0..n).map(|k| srv(&format!("{id}-{k}"), &format!("S{k}"))).collect() }
    }

    fn input(state: TrayState, groups: Vec<TrayGroup>) -> TrayInput {
        let first = groups.iter().flat_map(|g| &g.servers).next().map(|s| s.id.clone());
        TrayInput { state, live: first.clone(), selected: first, groups, ..Default::default() }
    }

    fn entries(items: &[TrayItem]) -> Vec<&TrayEntry> {
        items.iter().filter_map(|i| if let TrayItem::Entry(e) = i { Some(e) } else { None }).collect()
    }

    fn submenu<'a>(items: &'a [TrayItem], label: &str) -> Option<&'a [TrayItem]> {
        items.iter().find_map(|i| match i {
            TrayItem::Submenu { label: l, items } if l.replace(['\u{202A}', '\u{202C}'], "").starts_with(label) => Some(&items[..]),
            _ => None,
        })
    }

    fn n(s: &str) -> String {
        format!("SSTP • \u{202A}{s}\u{202C}")
    }

    #[test]
    fn labels_by_state() {
        let g = || vec![grp("a", false, 2)];
        let m = menu(&input(TrayState::Connected, g()));
        let e = entries(&m.items);
        assert_eq!(e[0].label, format!("Connected · {}", n("S0")));
        assert!(!e[0].enabled && e[0].action.is_none() && e[0].flag.as_deref() == Some("de"));
        assert_eq!(e[1].label, format!("Disconnect from {}", n("S0")));
        assert_eq!(e[1].action, Some(TrayAction::Disconnect));
        assert_eq!(e.last().unwrap().label, "Disconnect and quit");
        assert_eq!(e.last().unwrap().action, Some(TrayAction::Quit { disconnect: true }));

        let e2 = menu(&input(TrayState::Connecting, g()));
        assert_eq!(entries(&e2.items)[1].label, "Cancel");
        let err = menu(&input(TrayState::Error, g()));
        let e = entries(&err.items);
        assert_eq!(e[0].label, format!("Couldn't connect · {}", n("S0")));
        assert_eq!((e[1].label.clone(), e[1].action.clone()), (format!("Retry {}", n("S0")), Some(TrayAction::Connect("a-0".into()))));
        assert_eq!(e.last().unwrap().label, "Disconnect and quit");

        let mut d = input(TrayState::Disconnected, g());
        d.selected = Some("a-1".into());
        let m = menu(&d);
        let e = entries(&m.items);
        assert_eq!(e[0].label, "Not connected");
        assert_eq!(e[0].flag, None);
        assert_eq!((e[1].label.clone(), e[1].action.clone()), (format!("Connect to {}", n("S1")), Some(TrayAction::Connect("a-1".into()))));
        assert_eq!(e.last().unwrap().action, Some(TrayAction::Quit { disconnect: false }));
        assert_eq!(e[e.len() - 2].label, "Show Foxy");
        d.visible = true;
        assert_eq!(entries(&menu(&d).items).iter().rev().nth(1).unwrap().label, "Hide Foxy");
    }

    #[test]
    fn empty_catalog() {
        let m = menu(&input(TrayState::Disconnected, vec![grp("my", false, 0)]));
        let e = entries(&m.items);
        assert_eq!(e[0].label, "No servers");
        assert_eq!((e[1].label.as_str(), e[1].action.clone()), ("Add server…", Some(TrayAction::AddServer)));
        assert!(submenu(&m.items, "Servers").is_none());
        assert_eq!(m.tooltip, "Foxy · No servers");
    }

    #[test]
    fn single_group_is_inline() {
        let m = menu(&input(TrayState::Disconnected, vec![grp("sub", true, 3), grp("my", false, 0)]));
        let s = submenu(&m.items, "Servers").unwrap();
        assert!(s.iter().all(|i| !matches!(i, TrayItem::Submenu { .. })));
        let e = entries(s);
        assert_eq!(e[0].label, "Update subscription");
        assert!(matches!(s[1], TrayItem::Separator));
        assert_eq!(e.len(), 1 + 3 + 1);
        assert_eq!(e.last().unwrap().action, Some(TrayAction::OpenServers));

        let m = menu(&input(TrayState::Disconnected, vec![grp("my", false, 2)]));
        let e = entries(submenu(&m.items, "Servers").unwrap());
        assert_eq!(e[0].label, n("S0"));
        assert!(e[0].checked && e[0].flag.is_none(), "the selected server shows a check instead of its flag");
        assert_eq!(e[1].flag.as_deref(), Some("de"));
        assert!(e[1].text().contains(" • \u{1F1E9}\u{1F1EA} "), "{}", e[1].text());
        assert_eq!(e[0].text(), e[0].label, "a checked server has no flag");
    }

    #[test]
    fn caps_and_more() {
        let mut groups = vec![grp("big", true, 42), grp("my", false, 3)];
        let m = menu(&input(TrayState::Disconnected, groups.clone()));
        let s = submenu(&m.items, "Servers").unwrap();
        let big = submenu(s, "Gbig · 42").unwrap();
        let e = entries(big);
        assert_eq!(e.len(), 1 + GROUP_SERVERS_MAX + 1);
        assert_eq!((e.last().unwrap().label.as_str(), e.last().unwrap().action.clone()), ("More… (27)", Some(TrayAction::OpenGroup("big".into()))));
        assert_eq!(entries(submenu(s, "Gmy · 3").unwrap()).len(), 3);

        groups.extend((0..20).map(|k| grp(&format!("x{k}"), false, 1)));
        let m = menu(&input(TrayState::Disconnected, groups));
        let s = submenu(&m.items, "Servers").unwrap();
        assert_eq!(s.iter().filter(|i| matches!(i, TrayItem::Submenu { .. })).count(), GROUPS_MAX);
        let e = entries(s);
        assert_eq!(e[e.len() - 2].label, "More groups…");
        assert_eq!(e[e.len() - 1].label, "All servers…");
    }

    #[test]
    fn recent_and_updating() {
        let mut i = input(TrayState::Connected, vec![grp("a", true, 3), grp("b", false, 2)]);
        i.live = Some("b-1".into());
        i.recent = vec!["b-1".into(), "gone".into(), "a-2".into(), "a-0".into(), "a-1".into(), "b-0".into(), "x".into()];
        i.updating = Some("a".into());
        let m = menu(&i);
        let s = submenu(&m.items, "Servers").unwrap();
        let e = entries(s);
        assert_eq!(e[0].label, "Recent");
        assert!(e[0].action.is_none());
        let rec: Vec<_> = e[1..6].iter().map(|e| (e.label.clone(), e.checked)).collect();
        assert_eq!(rec, vec![(n("S1"), true), (n("S2"), false), (n("S0"), false), (n("S1"), false), (n("S0"), false)]);
        assert!(matches!(s[6], TrayItem::Separator));
        let upd = entries(submenu(s, "Ga · 3").unwrap())[0];
        assert!(!upd.enabled && upd.action == Some(TrayAction::UpdateSubscription("a".into())));
        assert!(entries(submenu(s, "Gb · 2").unwrap())[0].enabled);
    }

    #[test]
    fn tooltip_and_names() {
        let mut i = input(TrayState::Connected, vec![grp("a", false, 1)]);
        i.latency_ms = Some(42);
        assert_eq!(menu(&i).tooltip, "Foxy · Connected · 42 ms · SSTP • 🇩🇪 \u{202A}S0\u{202C}");
        i.state = TrayState::Connecting;
        assert_eq!(menu(&i).tooltip, "Foxy · Connecting · SSTP • 🇩🇪 \u{202A}S0\u{202C}");

        assert_eq!(clean("a\u{0}b\n\u{202E}c &d"), "\u{202A}abc &d\u{202C}");
        let long = clean(&"x".repeat(60));
        assert_eq!(long.chars().count(), NAME_MAX + 2);
        assert!(long.ends_with("…\u{202C}"));
        assert_eq!(clean(&"y".repeat(NAME_MAX)), format!("\u{202A}{}\u{202C}", "y".repeat(NAME_MAX)));
        assert_eq!(clean("فاکسی ۲"), "\u{202B}فاکسی ۲\u{202C}");
        assert_eq!(clean("12 تهران"), "\u{202B}12 تهران\u{202C}");
        assert_eq!(code("lan"), None);
        assert_eq!(emoji("de"), "🇩🇪");
    }

    #[test]
    fn equal_when_nothing_shown_changed() {
        let i = input(TrayState::Connected, vec![grp("a", false, 2)]);
        assert_eq!(menu(&i), menu(&i.clone()));
        let mut j = i.clone();
        j.latency_ms = Some(9);
        assert_eq!(menu(&i).items, menu(&j).items, "latency changes the tooltip only");
    }
}
