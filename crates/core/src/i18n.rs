//! The Fluent catalog shared by core and every shell. Core only hands out message ids and the catalog text;
//! shells format with their Fluent implementation.

/// Per locale: core messages (`core.ftl`) and screen text (`ui.ftl`). Core ids a locale lacks fall back to English
/// in the shell.
const CATALOGS: &[(&str, &str)] = &[
    ("en", concat!(include_str!("../../../i18n/en/core.ftl"), "\n", include_str!("../../../i18n/en/ui.ftl"))),
    ("fa", concat!(include_str!("../../../i18n/fa/core.ftl"), "
", include_str!("../../../i18n/fa/ui.ftl"))),
];

/// The `.ftl` text for a locale (`"en"`, `"fa"`…), if bundled.
pub fn catalog(locale: &str) -> Option<&'static str> {
    CATALOGS.iter().find(|(l, _)| *l == locale).map(|(_, c)| *c)
}

/// Whether a locale is written right to left.
pub fn is_rtl(locale: &str) -> bool {
    matches!(locale.split(['-', '_']).next(), Some("fa" | "ar" | "he" | "ur"))
}

/// A catalog date ("Dec 18"; Persian: the Jalali "۲۷ آذر") for a Unix time in UTC.
pub fn short_date(locale: &str, unix_secs: i64) -> String {
    let (y, m, d) = civil(unix_secs.div_euclid(86_400));
    if locale.starts_with("fa") {
        const FA: [&str; 12] = ["فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"];
        let (_, jm, jd) = jalali(y, m, d);
        return localize_digits(locale, &format!("{jd} {}", FA[jm as usize - 1]));
    }
    const EN: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!("{} {d}", EN[m as usize - 1])
}

/// Days since 1970-01-01 → (year, month, day) (Howard Hinnant's algorithm).
pub(crate) fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Gregorian → Jalali (the arithmetic of jalaali-js, valid for 1600–3177).
fn jalali(gy: i64, gm: i64, gd: i64) -> (i64, i64, i64) {
    const G_D_M: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let gy2 = if gm > 2 { gy + 1 } else { gy };
    let mut days = 355_666 + 365 * gy + (gy2 + 3) / 4 - (gy2 + 99) / 100 + (gy2 + 399) / 400 + gd + G_D_M[gm as usize - 1];
    let mut jy = -1595 + 33 * (days / 12_053);
    days %= 12_053;
    jy += 4 * (days / 1461);
    days %= 1461;
    if days > 365 {
        jy += (days - 1) / 365;
        days = (days - 1) % 365;
    }
    if days < 186 { (jy, 1 + days / 31, 1 + days % 31) } else { (jy, 7 + (days - 186) / 30, 1 + (days - 186) % 30) }
}

#[test]
fn short_dates() {
    let dec18 = 1_797_552_000; // 2026-12-18
    assert_eq!(short_date("en", dec18), "Dec 18");
    assert_eq!(short_date("fa", dec18), "۲۷ آذر");
    assert_eq!(jalali(2025, 3, 21), (1404, 1, 1));
    assert_eq!(civil(0), (1970, 1, 1));
}

/// Writes ASCII digits in the locale's digits (Persian: ۰–۹, `%` → `٪`; the decimal point stays `.`). Shells format numbers
/// with this so translations never carry digits.
pub fn localize_digits(locale: &str, text: &str) -> String {
    if !locale.starts_with("fa") {
        return text.to_string();
    }
    // A number run touching a Latin letter is part of a name ("Hysteria2", "tun0") and stays as is.
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() * 2);
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_ascii_digit() {
            out.push(if chars[i] == '%' { '٪' } else { chars[i] });
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && (chars[i].is_ascii_digit() || (chars[i] == '.' && chars.get(i + 1).is_some_and(char::is_ascii_digit))) {
            i += 1;
        }
        let letter_before = |k: usize| k > 0 && chars[k - 1].is_ascii_alphabetic();
        let named = letter_before(start)
            || (start > 1 && chars[start - 1] == ' ' && letter_before(start - 1))
            || chars.get(i).is_some_and(char::is_ascii_alphabetic);
        for &c in &chars[start..i] {
            out.push(match c {
                _ if named => c,
                '.' => '.',
                d => char::from_u32('۰' as u32 + (d as u32 - '0' as u32)).unwrap_or(d),
            });
        }
    }
    out
}

pub fn locales() -> impl Iterator<Item = &'static str> {
    CATALOGS.iter().map(|(l, _)| *l)
}

/// Message ids defined in a catalog (lines `id = …`).
pub fn message_ids(catalog: &str) -> impl Iterator<Item = &str> {
    catalog.lines().filter_map(|l| {
        let (id, _) = l.split_once(" =")?;
        (!id.starts_with([' ', '#', '-', '.']) && !id.is_empty()).then_some(id)
    })
}

#[cfg(test)]
mod tests {
    use foxy_module::{FieldKind, Section};

    use super::*;
    use crate::registry;

    fn labels(sections: &[Section], out: &mut Vec<&'static str>) {
        for s in sections {
            out.push(s.label);
            for f in &s.fields {
                out.push(f.label);
                out.extend(f.hint);
                match &f.kind {
                    FieldKind::Choice(c) | FieldKind::Flags(c) => out.extend(c.iter().map(|c| c.label)),
                    FieldKind::Page(sub) => labels(sub, out),
                    FieldKind::List(item) => labels(&[Section::new("item", "field-rules", item.clone())], out),
                    FieldKind::Rules { matchers, actions } => {
                        out.extend(matchers.iter().chain(actions).map(|c| c.label))
                    }
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn persian_ui_catalog_has_every_english_ui_id() {
        let en: Vec<&str> = message_ids(catalog("en").unwrap()).filter(|i| i.starts_with("ui-")).collect();
        let fa: Vec<&str> = message_ids(catalog("fa").unwrap()).collect();
        let missing: Vec<_> = en.iter().filter(|i| !fa.contains(i)).collect();
        assert!(missing.is_empty(), "missing in fa/ui.ftl: {missing:?}");
        assert!(is_rtl("fa") && is_rtl("fa-IR") && !is_rtl("en"));
    }

    #[test]
    fn digits_follow_the_locale() {
        assert_eq!(localize_digits("fa", "24.8 Mb/s · 0.4%"), "۲۴.۸ Mb/s · ۰.۴٪");
        assert_eq!(localize_digits("fa", "Hysteria2."), "Hysteria2.");
        assert_eq!(localize_digits("fa", "58 ms"), "۵۸ ms");
        assert_eq!(localize_digits("fa", "Frankfurt 2"), "Frankfurt 2");
        assert_eq!(localize_digits("en", "24.8"), "24.8");
    }

    #[test]
    fn every_id_in_english_catalog() {
        let ids: Vec<&str> = message_ids(catalog("en").unwrap()).collect();
        let mut used = Vec::new();
        for m in registry::modules() {
            used.push(m.label());
            labels(&m.form().sections, &mut used);
        }
        labels(&crate::settings::form().sections, &mut used);
        labels(&crate::settings::overrides_form().sections, &mut used);
        // ids produced outside forms (validation, notices, capability notes)
        used.extend([
            "error-required",
            "error-port",
            "error-range",
            "error-choice",
            "error-data",
            "error-ip",
            "error-cidr",
            "error-https-only",
            "error-vless-id",
            "error-vless-flow-transport",
            "error-reality-public-key",
            "error-reality-short-id",
            "error-sha256-hex",
            "error-wg-key",
            "error-ss2022-key",
            "error-port-range",
            "error-uuid",
            "error-pem",
            "error-host",
            "error-awg-junk",
            "error-awg-padding",
            "error-awg-header",
            "error-awg-header-overlap",
            "error-awg-signature",
            "speed-off",
            "speed-unreachable",
            "error-ovpn-cert-key",
            "error-ovpn-auth",
            "notice-import-skipped",
            "notice-import-adapted",
            "cap-engine-missing",
            "cap-traffic-mode",
            "cap-custom-dns",
            "cap-routing-rules",
            "cap-app-rules",
            "cap-ipv6",
            "cap-kill-switch",
            "error-asset-http",
            "error-asset-size",
            "error-asset-format",
            "diag-no-server",
            "diag-asset-failed",
            "diag-engine-start",
            "diag-unreachable",
            "diag-udp-blocked",
            "diag-tunnel-lost",
            "diag-server-certificate",
            "diag-draft-reality",
            "diag-draft-tls",
            "diag-draft-rejected",
            "diag-draft-failed",
        ]);
        let missing: Vec<_> = used.iter().filter(|id| !ids.contains(id)).collect();
        assert!(missing.is_empty(), "missing in en/core.ftl: {missing:?}");
    }
}
