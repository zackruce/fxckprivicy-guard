use flate2::read::GzDecoder;
use regex::Regex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::BufReader;
use std::sync::OnceLock;
use url::Url;

static SITES_GZ: &[u8] = include_bytes!("../assets/sites.json.gz");
static GUIDES_GZ: &[u8] = include_bytes!("../assets/deletion_guides.json.gz");
static BROKERS_GZ: &[u8] = include_bytes!("../assets/brokers.json.gz");
static EMAIL_CHECKS_JSON: &str = include_str!("../assets/email_checks.json");
static AUTHORITIES_JSON: &str = include_str!("../assets/authorities.json");

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SiteProbe {
    pub name: String,
    pub domain: String,
    pub url_template: String,
    pub probe_url: Option<String>,
    pub check_type: String,
    #[serde(default)]
    pub presence_strs: Vec<String>,
    #[serde(default)]
    pub absence_strs: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub is_nsfw: bool,
    pub rank: u64,
    pub regex_check: Option<String>,
    #[serde(skip)]
    pub compiled_regex: Option<Regex>,
    #[serde(skip)]
    pub presence_strs_lower: Vec<String>,
    #[serde(skip)]
    pub absence_strs_lower: Vec<String>,
}

impl SiteProbe {
    pub fn prepare(&mut self) {
        self.compiled_regex = self
            .regex_check
            .as_deref()
            .and_then(|pat| Regex::new(pat).ok());
        self.presence_strs_lower = self
            .presence_strs
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_lowercase())
            .collect();
        self.absence_strs_lower = self
            .absence_strs
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_lowercase())
            .collect();
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EmailCheck {
    pub name: String,
    pub domain: String,
    pub uri_check: String,
    pub method: String,
    pub body: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub e_code: u16,
    pub e_string: Option<String>,
    pub m_string: Option<String>,
    pub m_code: Option<u16>,
    pub category: String,
    pub input_op: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DeletionGuide {
    pub name: String,
    pub domains: Vec<String>,
    pub delete_url: String,
    #[serde(default)]
    pub export_url: String,
    #[serde(default)]
    pub deactivate_url: String,
    pub difficulty: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BrokerInfo {
    pub id: String,
    pub name: String,
    pub email: String,
    pub website: String,
    pub opt_out_url: String,
    pub region: String,
    pub category: String,
    #[serde(default)]
    pub countries: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuthorityInfo {
    pub country: String,
    pub code: String,
    pub region: String,
    pub authority: String,
    pub acronym: String,
    pub law: String,
    pub website: String,
}

struct GuidesIndex {
    guides: Vec<DeletionGuide>,
    by_domain: HashMap<String, usize>,
    by_name: HashMap<String, usize>,
}

impl GuidesIndex {
    fn from_guides(guides: Vec<DeletionGuide>) -> Self {
        let mut by_domain = HashMap::with_capacity(guides.len().saturating_mul(2));
        let mut by_name = HashMap::with_capacity(guides.len());
        for (idx, g) in guides.iter().enumerate() {
            by_name.entry(g.name.to_lowercase()).or_insert(idx);
            for d in &g.domains {
                let clean = d.to_lowercase().trim_start_matches("www.").to_string();
                by_domain.entry(clean).or_insert(idx);
            }
        }
        // Common domain aliases
        for (alias, target) in [
            ("x.com", "twitter.com"),
            ("steampowered.com", "store.steampowered.com"),
            ("t.me", "telegram.org"),
            ("gist.github.com", "github.com"),
        ] {
            if let Some(&idx) = by_domain.get(target) {
                by_domain.entry(alias.to_string()).or_insert(idx);
            }
        }
        Self {
            guides,
            by_domain,
            by_name,
        }
    }
}

pub struct Catalog {
    sites: OnceLock<Vec<SiteProbe>>,
    email_checks: OnceLock<Vec<EmailCheck>>,
    guides_index: OnceLock<GuidesIndex>,
    brokers: OnceLock<Vec<BrokerInfo>>,
    authorities: OnceLock<Vec<AuthorityInfo>>,
}

fn gunzip_json<T: DeserializeOwned>(bytes: &[u8], asset_name: &str) -> T {
    let reader = BufReader::new(GzDecoder::new(bytes));
    serde_json::from_reader(reader)
        .unwrap_or_else(|e| panic!("Failed to deserialize embedded {asset_name}: {e}"))
}

pub fn root_domain(raw_url: &str) -> String {
    if let Ok(parsed) = Url::parse(raw_url)
        && let Some(host) = parsed.host_str()
    {
        let h = host.to_lowercase();
        return h.strip_prefix("www.").unwrap_or(&h).to_string();
    }
    raw_url
        .trim()
        .to_lowercase()
        .trim_start_matches("www.")
        .to_string()
}

/// Normalizes common jurisdiction inputs and aliases (e.g. `uk` -> `gb`, `usa` -> `us`).
pub fn normalize_jurisdiction(input: &str) -> String {
    let q = input.trim().to_lowercase();
    match q.as_str() {
        "uk" | "u.k." | "united kingdom" | "great britain" | "britain" => "gb".to_string(),
        "usa" | "u.s." | "u.s.a." | "united states" | "united states of america" => "us".to_string(),
        _ => q,
    }
}

impl Catalog {
    /// Instant constructor returning a lazy `Catalog` whose datasets deserialize on first access.
    pub fn load() -> anyhow::Result<Self> {
        Ok(Self {
            sites: OnceLock::new(),
            email_checks: OnceLock::new(),
            guides_index: OnceLock::new(),
            brokers: OnceLock::new(),
            authorities: OnceLock::new(),
        })
    }

    pub fn sites(&self) -> &[SiteProbe] {
        self.sites.get_or_init(|| {
            let mut sites: Vec<SiteProbe> = gunzip_json(SITES_GZ, "assets/sites.json.gz");
            for site in &mut sites {
                site.prepare();
            }
            sites
        })
    }

    pub fn email_checks(&self) -> &[EmailCheck] {
        self.email_checks.get_or_init(|| {
            serde_json::from_str(EMAIL_CHECKS_JSON)
                .unwrap_or_else(|e| panic!("Failed to deserialize embedded assets/email_checks.json: {e}"))
        })
    }

    fn guides_index(&self) -> &GuidesIndex {
        self.guides_index.get_or_init(|| {
            let guides: Vec<DeletionGuide> =
                gunzip_json(GUIDES_GZ, "assets/deletion_guides.json.gz");
            GuidesIndex::from_guides(guides)
        })
    }

    pub fn guides(&self) -> &[DeletionGuide] {
        &self.guides_index().guides
    }

    pub fn brokers(&self) -> &[BrokerInfo] {
        self.brokers
            .get_or_init(|| gunzip_json(BROKERS_GZ, "assets/brokers.json.gz"))
    }

    pub fn authorities(&self) -> &[AuthorityInfo] {
        self.authorities.get_or_init(|| {
            serde_json::from_str(AUTHORITIES_JSON)
                .unwrap_or_else(|e| panic!("Failed to deserialize embedded assets/authorities.json: {e}"))
        })
    }

    /// Non-blocking snapshot of already-loaded catalog counts for GUI sidebar rendering.
    pub fn loaded_counts(&self) -> (Option<usize>, Option<usize>, Option<usize>, Option<usize>) {
        (
            self.sites.get().map(Vec::len),
            self.guides_index.get().map(|g| g.guides.len()),
            self.brokers.get().map(Vec::len),
            self.authorities.get().map(Vec::len),
        )
    }

    /// Warms all embedded datasets (intended for background GUI preloading).
    pub fn preload_all(&self) {
        let _ = self.authorities();
        let _ = self.email_checks();
        let _ = self.brokers();
        let _ = self.guides();
        let _ = self.sites();
    }

    pub fn match_guide(&self, domain: &str, site_name: &str) -> Option<&DeletionGuide> {
        let idx_map = self.guides_index();
        let d = domain.to_lowercase();
        let clean = d.strip_prefix("www.").unwrap_or(&d);
        if let Some(&idx) = idx_map.by_domain.get(clean) {
            return Some(&idx_map.guides[idx]);
        }
        // Try base two-segment domain
        let parts: Vec<&str> = clean.split('.').collect();
        if parts.len() > 2 {
            let tail = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
            if let Some(&idx) = idx_map.by_domain.get(&tail) {
                return Some(&idx_map.guides[idx]);
            }
        }
        let n = site_name.to_lowercase();
        if let Some(&idx) = idx_map.by_name.get(&n) {
            return Some(&idx_map.guides[idx]);
        }
        None
    }

    /// Returns true if `broker` matches `region_filter` (either macro-region or `countries` list).
    pub fn broker_matches_jurisdiction(broker: &BrokerInfo, region_filter: &str) -> bool {
        let raw = region_filter.trim().to_lowercase();
        if raw.is_empty() || raw == "all" {
            return true;
        }
        let norm = normalize_jurisdiction(&raw);
        if broker.region.eq_ignore_ascii_case(&raw) || broker.region.eq_ignore_ascii_case(&norm) {
            return true;
        }
        broker
            .countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&norm) || c.eq_ignore_ascii_case(&raw))
    }

    /// Shared broker filter used by CLI and helpers.
    pub fn filter_brokers(&self, region: &str, query: &str, email_only: bool) -> Vec<&BrokerInfo> {
        let q = query.trim().to_lowercase();
        self.brokers()
            .iter()
            .filter(|b| {
                if email_only && b.email.trim().is_empty() {
                    return false;
                }
                if !Self::broker_matches_jurisdiction(b, region) {
                    return false;
                }
                if !q.is_empty()
                    && !b.name.to_lowercase().contains(&q)
                    && !b.category.to_lowercase().contains(&q)
                    && !b.email.to_lowercase().contains(&q)
                {
                    return false;
                }
                true
            })
            .collect()
    }

    /// Multi-pass authority lookup:
    /// 1. Exact ISO code match (with alias normalization: `uk` -> `gb`, `usa` -> `us`).
    /// 2. Exact country name match.
    /// 3. Country substring match only when query has >= 3 characters.
    pub fn find_authority(&self, country: &str) -> Option<&AuthorityInfo> {
        let raw = country.trim().to_lowercase();
        if raw.is_empty() {
            return None;
        }
        let authorities = self.authorities();
        let norm = normalize_jurisdiction(&raw);

        // Pass 1: exact ISO code match
        if let Some(a) = authorities
            .iter()
            .find(|a| a.code.eq_ignore_ascii_case(&norm) || a.code.eq_ignore_ascii_case(&raw))
        {
            return Some(a);
        }

        // Pass 2: exact country name match
        if let Some(a) = authorities
            .iter()
            .find(|a| a.country.to_lowercase() == raw)
        {
            return Some(a);
        }

        // Pass 3: substring match only for queries >= 3 chars
        if raw.chars().count() >= 3
            && let Some(a) = authorities
                .iter()
                .find(|a| a.country.to_lowercase().contains(&raw))
        {
            return Some(a);
        }

        None
    }

    /// State-aware authority lookup that resolves US sub-jurisdictions (`US-CA`, `US-CO`)
    /// before falling back to `find_authority(country)`.
    pub fn find_authority_for_location(
        &self,
        country: &str,
        state_region: &str,
    ) -> Option<&AuthorityInfo> {
        let c_norm = normalize_jurisdiction(country);
        let state = state_region.trim().to_lowercase();
        let is_us = c_norm == "us" || c_norm.starts_with("united states") || c_norm.is_empty();

        if is_us && !state.is_empty() {
            if (matches!(state.as_str(), "california" | "ca" | "us-ca")
                || state.contains("california"))
                && let Some(a) = self.find_authority("US-CA")
            {
                return Some(a);
            }
            if (matches!(state.as_str(), "colorado" | "co" | "us-co")
                || state.contains("colorado"))
                && let Some(a) = self.find_authority("US-CO")
            {
                return Some(a);
            }
        }

        self.find_authority(country)
    }

    #[cfg(test)]
    pub fn from_test_parts(mut sites: Vec<SiteProbe>, email_checks: Vec<EmailCheck>) -> Self {
        for s in &mut sites {
            s.prepare();
        }
        let sites_lock = OnceLock::new();
        let _ = sites_lock.set(sites);
        let email_lock = OnceLock::new();
        let _ = email_lock.set(email_checks);
        let guides_lock = OnceLock::new();
        let _ = guides_lock.set(GuidesIndex::from_guides(Vec::new()));
        let brokers_lock = OnceLock::new();
        let _ = brokers_lock.set(Vec::new());
        let auth_lock = OnceLock::new();
        let _ = auth_lock.set(Vec::new());
        Self {
            sites: sites_lock,
            email_checks: email_lock,
            guides_index: guides_lock,
            brokers: brokers_lock,
            authorities: auth_lock,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn embedded_catalogs_load_and_match() {
        let cat = Catalog::load().expect("catalogs should load");
        // Lazy: nothing loaded yet
        assert_eq!(cat.loaded_counts(), (None, None, None, None));

        assert!(cat.sites().len() > 20_000);
        assert!(cat.guides().len() > 3_000);
        assert!(cat.brokers().len() > 1_000);
        assert!(!cat.email_checks().is_empty());
        assert!(!cat.authorities().is_empty());

        let ig = cat
            .match_guide("instagram.com", "Instagram")
            .expect("instagram guide");
        assert!(!ig.delete_url.is_empty());
        let x = cat.match_guide("x.com", "Twitter").expect("x.com alias");
        assert!(!x.delete_url.is_empty());
        assert!(cat.find_authority("India").is_some());
    }

    #[test]
    fn lazy_catalog_loads_datasets_independently_and_concurrently() {
        let cat = Arc::new(Catalog::load().expect("catalog"));
        assert_eq!(cat.loaded_counts(), (None, None, None, None));

        // Access only brokers; sites and guides remain unloaded
        assert!(cat.brokers().len() > 1_000);
        let (s, g, b, a) = cat.loaded_counts();
        assert!(s.is_none());
        assert!(g.is_none());
        assert!(b.is_some());
        assert!(a.is_none());

        // Concurrent access across threads
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let c = cat.clone();
                std::thread::spawn(move || {
                    assert!(c.guides().len() > 3_000);
                    assert!(!c.authorities().is_empty());
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert!(cat.loaded_counts().1.is_some());
        assert!(cat.loaded_counts().3.is_some());
    }

    #[test]
    fn all_50_iso_authority_codes_and_aliases_resolve_accurately() {
        let cat = Catalog::load().expect("catalog");
        assert_eq!(cat.authorities().len(), 50);

        for entry in cat.authorities() {
            let found = cat
                .find_authority(&entry.code)
                .unwrap_or_else(|| panic!("ISO code {} should resolve", entry.code));
            assert_eq!(
                found.code, entry.code,
                "ISO code {} mismatched to {}",
                entry.code, found.code
            );
        }

        assert_eq!(cat.find_authority("uk").unwrap().code, "GB");
        assert_eq!(cat.find_authority("us").unwrap().code, "US");
        assert_eq!(cat.find_authority("usa").unwrap().code, "US");
        assert_eq!(cat.find_authority("ca").unwrap().code, "CA");
        assert_eq!(cat.find_authority("in").unwrap().code, "IN");
        assert_eq!(cat.find_authority("au").unwrap().code, "AU");
        assert_eq!(cat.find_authority("de").unwrap().code, "DE");
        assert_eq!(cat.find_authority("es").unwrap().code, "ES");

        // State-aware lookup
        assert_eq!(
            cat.find_authority_for_location("United States", "California")
                .unwrap()
                .code,
            "US-CA"
        );
        assert_eq!(
            cat.find_authority_for_location("US", "Colorado")
                .unwrap()
                .code,
            "US-CO"
        );
        assert_eq!(
            cat.find_authority_for_location("United States", "Texas")
                .unwrap()
                .code,
            "US"
        );
    }

    #[test]
    fn broker_jurisdiction_filter_matches_uk_gb_in_ca_au() {
        let cat = Catalog::load().expect("catalog");
        let uk = cat.filter_brokers("uk", "", false);
        let gb = cat.filter_brokers("gb", "", false);
        let in_b = cat.filter_brokers("in", "", false);
        let ca = cat.filter_brokers("ca", "", false);
        let au = cat.filter_brokers("au", "", false);

        assert_eq!(uk.len(), 20);
        assert_eq!(gb.len(), 20);
        assert_eq!(in_b.len(), 4);
        assert_eq!(ca.len(), 14);
        assert_eq!(au.len(), 6);

        assert!(cat.filter_brokers("us", "", false).len() > 900);
        assert!(cat.filter_brokers("eu", "", false).len() > 200);
        assert!(cat.filter_brokers("global", "", false).len() > 100);
        assert_eq!(cat.filter_brokers("all", "", false).len(), cat.brokers().len());
    }
}
