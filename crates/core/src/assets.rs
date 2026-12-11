//! Content-addressed assets (geo files, rule sets). The runner gets bytes, never a path: the plan carries
//! [`AssetRef`]s and the runner stores each one as `<asset_dir>/<file_name()>`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GeoKind {
    GeoIp,
    GeoSite,
}

impl GeoKind {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::GeoIp => "geoip",
            Self::GeoSite => "geosite",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AssetFormat {
    /// Xray/v2ray protobuf geo list.
    Dat,
    /// sing-box binary rule set.
    Srs,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AssetRef {
    /// Lower-case hex.
    pub sha256: String,
    pub format: AssetFormat,
}

impl AssetRef {
    pub fn of(bytes: &[u8], format: AssetFormat) -> Self {
        Self {
            sha256: sha256_hex(bytes),
            format,
        }
    }

    /// `<sha256>.dat` or `<sha256>.srs`; Xray references `ext:<sha256>.dat:<tag>`.
    pub fn file_name(&self) -> String {
        let ext = match self.format {
            AssetFormat::Dat => "dat",
            AssetFormat::Srs => "srs",
        };
        format!("{}.{ext}", self.sha256)
    }
}

/// One tag of a geo list converted to a sing-box rule set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrsAsset {
    pub kind: GeoKind,
    pub tag: String,
    pub asset: AssetRef,
    /// GeoIp only: the tag's ranges, for [`crate::settings::L3Routing::IpOnly`] routes.
    #[serde(default)]
    pub cidrs: Vec<String>,
}

/// The geo files a connect uses.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GeoAssets {
    pub geoip_dat: Option<AssetRef>,
    pub geosite_dat: Option<AssetRef>,
    pub srs: Vec<SrsAsset>,
    /// Settings' remote rule sets (sing-box downloads and refreshes them itself).
    #[serde(default)]
    pub remote: Vec<crate::settings::RuleSet>,
}

impl GeoAssets {
    pub fn dat(&self, kind: GeoKind) -> Option<&AssetRef> {
        match kind {
            GeoKind::GeoIp => self.geoip_dat.as_ref(),
            GeoKind::GeoSite => self.geosite_dat.as_ref(),
        }
    }

    pub fn srs(&self, kind: GeoKind, tag: &str) -> Option<&AssetRef> {
        self.srs
            .iter()
            .find(|s| s.kind == kind && s.tag == tag)
            .map(|s| &s.asset)
    }

    /// Every asset the runner must have before starting the engines.
    pub fn all(&self) -> Vec<&AssetRef> {
        self.geoip_dat
            .iter()
            .chain(&self.geosite_dat)
            .chain(self.srs.iter().map(|s| &s.asset))
            .collect()
    }

    #[cfg(test)]
    pub fn with_srs(tags: &[(GeoKind, &str)]) -> Self {
        let srs = tags
            .iter()
            .map(|(kind, tag)| SrsAsset {
                kind: *kind,
                tag: tag.to_string(),
                asset: AssetRef::of(tag.as_bytes(), AssetFormat::Srs),
                cidrs: Vec::new(),
            })
            .collect();
        Self {
            srs,
            ..Default::default()
        }
    }
}

/// What an asset is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetRole {
    /// The geoip/geosite `.dat` used by default (bundled or updated).
    GeoDat(GeoKind),
    /// A provider's geo file ([`crate::routing::GeoFiles`]), used instead of the bundled one by its servers.
    GeoDatFrom { kind: GeoKind, url: String },
    /// One tag converted from a `.dat` (`source` is its sha256).
    Srs {
        kind: GeoKind,
        tag: String,
        source: String,
    },
}

/// One row of the asset index (the bytes live in the UI data dir, content-addressed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRecord {
    pub asset: AssetRef,
    pub role: AssetRole,
    pub url: Option<String>,
    pub etag: Option<String>,
    pub size: u64,
    pub fetched_at: Option<i64>,
    /// A provider file: the provider's `updated_at` this copy was downloaded for ([`crate::routing::GeoFileVersion`]).
    #[serde(default)]
    pub updated_at: Option<i64>,
    /// Tags inside the file (for form pickers and validation).
    pub tags: Vec<String>,
    /// A GeoIp `.srs`: the tag's ranges ([`SrsAsset::cidrs`]).
    #[serde(default)]
    pub cidrs: Vec<String>,
}

/// An asset a plan needs that isn't registered yet. For `Srs`, convert the registered `.dat` with
/// [`crate::geo::dat_to_srs`] and register the result.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MissingAsset {
    pub kind: GeoKind,
    pub tag: String,
    pub format: AssetFormat,
    /// For `Srs`: the sha256 of the `.dat` the plan uses (bundled or a provider's), the one to convert from.
    #[serde(default)]
    pub source: Option<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
