use flate2::read::GzDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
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

pub struct Catalog {
    pub sites: Vec<SiteProbe>,
    pub email_checks: Vec<EmailCheck>,
    pub guides: Vec<DeletionGuide>,
    pub brokers: Vec<BrokerInfo>,
    pub authorities: Vec<AuthorityInfo>,
    guide_by_domain: HashMap<String, usize>,
    guide_by_name: HashMap<String, usize>,
}

fn gunzip_to_string(bytes: &[u8]) -> anyhow::Result<String> {
    let mut decoder = GzDecoder::new(bytes);
    let mut out = String::new();
    decoder.read_to_string(&mut out)?;
    Ok(out)
}

pub fn root_domain(raw_url: &str) -> String {
    if let Ok(parsed) = Url::parse(raw_url) {
        if let Some(host) = parsed.host_str() {
            let h = host.to_lowercase();
            return h.strip_prefix("www.").unwrap_or(&h).to_string();
        }
    }
    raw_url
        .trim()
        .to_lowercase()
        .trim_start_matches("www.")
        .to_string()
}

impl Catalog {
    pub fn load() -> anyhow::Result<Self> {
        let mut sites: Vec<SiteProbe> = serde_json::from_str(&gunzip_to_string(SITES_GZ)?)?;
        for site in &mut sites {
            site.prepare();
        }
        let guides: Vec<DeletionGuide> = serde_json::from_str(&gunzip_to_string(GUIDES_GZ)?)?;
        let brokers: Vec<BrokerInfo> = serde_json::from_str(&gunzip_to_string(BROKERS_GZ)?)?;
        let email_checks: Vec<EmailCheck> = serde_json::from_str(EMAIL_CHECKS_JSON)?;
        let authorities: Vec<AuthorityInfo> = serde_json::from_str(AUTHORITIES_JSON)?;

        let mut guide_by_domain = HashMap::new();
        let mut guide_by_name = HashMap::new();
        for (idx, g) in guides.iter().enumerate() {
            guide_by_name.entry(g.name.to_lowercase()).or_insert(idx);
            for d in &g.domains {
                let clean = d.to_lowercase().trim_start_matches("www.").to_string();
                guide_by_domain.entry(clean).or_insert(idx);
            }
        }
        // Common domain aliases
        for (alias, target) in [
            ("x.com", "twitter.com"),
            ("steampowered.com", "store.steampowered.com"),
            ("t.me", "telegram.org"),
            ("gist.github.com", "github.com"),
        ] {
            if let Some(&idx) = guide_by_domain.get(target) {
                guide_by_domain.entry(alias.to_string()).or_insert(idx);
            }
        }

        Ok(Self {
            sites,
            email_checks,
            guides,
            brokers,
            authorities,
            guide_by_domain,
            guide_by_name,
        })
    }

    pub fn match_guide(&self, domain: &str, site_name: &str) -> Option<&DeletionGuide> {
        let d = domain.to_lowercase();
        let clean = d.strip_prefix("www.").unwrap_or(&d);
        if let Some(&idx) = self.guide_by_domain.get(clean) {
            return Some(&self.guides[idx]);
        }
        // Try base two-segment domain
        let parts: Vec<&str> = clean.split('.').collect();
        if parts.len() > 2 {
            let tail = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
            if let Some(&idx) = self.guide_by_domain.get(&tail) {
                return Some(&self.guides[idx]);
            }
        }
        let n = site_name.to_lowercase();
        if let Some(&idx) = self.guide_by_name.get(&n) {
            return Some(&self.guides[idx]);
        }
        None
    }

    #[cfg(test)]
    pub fn from_test_parts(mut sites: Vec<SiteProbe>, email_checks: Vec<EmailCheck>) -> Self {
        for s in &mut sites {
            s.prepare();
        }
        Self {
            sites,
            email_checks,
            guides: Vec::new(),
            brokers: Vec::new(),
            authorities: Vec::new(),
            guide_by_domain: HashMap::new(),
            guide_by_name: HashMap::new(),
        }
    }

    pub fn find_authority(&self, country: &str) -> Option<&AuthorityInfo> {
        let q = country.trim().to_lowercase();
        if q.is_empty() {
            return None;
        }
        self.authorities.iter().find(|a| {
            a.country.to_lowercase() == q
                || a.code.to_lowercase() == q
                || a.country.to_lowercase().contains(&q)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalogs_load_and_match() {
        let cat = Catalog::load().expect("catalogs should load");
        assert!(cat.sites.len() > 20_000);
        assert!(cat.guides.len() > 3_000);
        assert!(cat.brokers.len() > 1_000);
        assert!(!cat.email_checks.is_empty());
        assert!(!cat.authorities.is_empty());

        let ig = cat.match_guide("instagram.com", "Instagram").expect("instagram guide");
        assert!(!ig.delete_url.is_empty());
        let x = cat.match_guide("x.com", "Twitter").expect("x.com alias");
        assert!(!x.delete_url.is_empty());
        assert!(cat.find_authority("India").is_some());
    }
}
