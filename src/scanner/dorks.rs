use crate::models::IdentityProfile;
use serde::Serialize;
use url::Url;

#[derive(Debug, Clone, Serialize)]
pub struct PrivacyDork {
    pub category: String,
    pub label: String,
    pub query: String,
    pub google_url: String,
    pub ddg_url: String,
}

fn build_dork(category: &str, label: &str, query: String) -> PrivacyDork {
    let mut g = Url::parse("https://www.google.com/search").unwrap();
    g.query_pairs_mut().append_pair("q", &query);

    let mut d = Url::parse("https://duckduckgo.com/").unwrap();
    d.query_pairs_mut().append_pair("q", &query);

    PrivacyDork {
        category: category.to_string(),
        label: label.to_string(),
        query,
        google_url: g.to_string(),
        ddg_url: d.to_string(),
    }
}

pub fn generate_dorks(identity: &IdentityProfile) -> Vec<PrivacyDork> {
    let mut out = Vec::new();

    let location_label = match (
        identity.state_region.trim(),
        identity.country.trim(),
    ) {
        ("", "") => String::new(),
        (st, "") => st.to_string(),
        ("", co) => co.to_string(),
        (st, co) => format!("{st}, {co}"),
    };
    let primary_loc = if !identity.state_region.trim().is_empty() {
        identity.state_region.trim()
    } else {
        identity.country.trim()
    };

    for name in &identity.full_names {
        let n = name.trim();
        if n.is_empty() {
            continue;
        }
        out.push(build_dork(
            "Leaked Docs",
            &format!("PDF / Word / Excel under \"{n}\""),
            format!("\"{n}\" (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)"),
        ));
        out.push(build_dork(
            "People Search",
            &format!("Data brokers & directories for \"{n}\""),
            format!("\"{n}\" (site:spokeo.com OR site:whitepages.com OR site:truecaller.com OR site:linkedin.com OR site:scribd.com)"),
        ));
        if !primary_loc.is_empty() {
            out.push(build_dork(
                "Location Exposure",
                &format!("Local directories & public records for \"{n}\" ({location_label})"),
                format!("\"{n}\" \"{primary_loc}\" (site:whitepages.com OR site:spokeo.com OR site:truepeoplesearch.com OR site:linkedin.com OR filetype:pdf)"),
            ));
        }
    }

    for email in &identity.emails {
        let e = email.trim();
        if e.is_empty() {
            continue;
        }
        out.push(build_dork(
            "Email Exposure",
            &format!("Public mentions of {e}"),
            format!("\"{e}\""),
        ));
        out.push(build_dork(
            "Pastes & Leaks",
            &format!("Paste sites for {e}"),
            format!("\"{e}\" (site:pastebin.com OR site:ghostbin.com OR site:github.com OR site:gist.github.com)"),
        ));
    }

    for handle in &identity.usernames {
        let h = handle.trim();
        if h.is_empty() {
            continue;
        }
        out.push(build_dork(
            "Handle Footprint",
            &format!("Comments & forums for \"{h}\""),
            format!("\"{h}\" (site:reddit.com OR site:disqus.com OR site:scribd.com OR inurl:forum OR inurl:member)"),
        ));
    }

    for phone in &identity.phones {
        let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() < 7 {
            continue;
        }
        let last10 = if digits.len() > 10 {
            &digits[digits.len() - 10..]
        } else {
            digits.as_str()
        };
        let cc = if digits.len() > 10 {
            Some(&digits[..digits.len() - 10])
        } else {
            None
        };
        let dashed = if last10.len() == 10 {
            format!("{}-{}-{}", &last10[..3], &last10[3..6], &last10[6..])
        } else {
            last10.to_string()
        };
        let query = if let Some(code) = cc {
            format!("(\"{last10}\" OR \"+{code}{last10}\" OR \"+{code} {last10}\" OR \"{dashed}\")")
        } else {
            format!("(\"{last10}\" OR \"{dashed}\")")
        };
        out.push(build_dork(
            "Phone Exposure",
            &format!("Public phone formats for *{last10}"),
            query,
        ));
    }

    out
}

pub fn search_removal_tools() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "Google: Remove Personal Info (Results About You)",
            "Request removal of phone numbers, addresses, emails, or IDs from Google Search",
            "https://support.google.com/websearch/troubleshooter/9685456",
        ),
        (
            "Google: Refresh Outdated Content",
            "Purge cached snippets/pages after you delete an account or post",
            "https://search.google.com/search-console/remove-outdated-content",
        ),
        (
            "Bing: Content Removal Tool",
            "Remove dead/cached URLs from Microsoft Bing search results",
            "https://www.bing.com/webmasters/tools/contentremoval",
        ),
        (
            "Wayback Machine Exclusion",
            "Request archival exclusion by emailing info@archive.org for personal pages you own",
            "https://help.archive.org/help/how-do-i-request-to-remove-something-from-archive-org/",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_phone_and_doc_dorks() {
        let id = IdentityProfile {
            usernames: vec!["demo_user".into()],
            emails: vec!["demo@example.com".into()],
            full_names: vec!["Demo Person".into()],
            phones: vec!["+91 9876543210".into()],
            country: "India".into(),
            state_region: "Delhi".into(),
        };
        let dorks = generate_dorks(&id);
        assert!(dorks.iter().any(|d| d.query.contains("+919876543210")));
        assert!(dorks.iter().any(|d| d.query.contains("filetype:pdf")));
        assert!(dorks.iter().any(|d| d.query.contains("demo@example.com")));
        assert!(
            dorks
                .iter()
                .any(|d| d.category == "Location Exposure" && d.query.contains("\"Delhi\"")),
            "state_region should generate location-scoped dork"
        );

        let country_only = IdentityProfile {
            full_names: vec!["Jane Doe".into()],
            country: "Canada".into(),
            ..Default::default()
        };
        let dorks_ca = generate_dorks(&country_only);
        assert!(dorks_ca
            .iter()
            .any(|d| d.category == "Location Exposure" && d.query.contains("\"Canada\"")));

        let no_loc = IdentityProfile {
            full_names: vec!["Jane Doe".into()],
            ..Default::default()
        };
        let dorks_none = generate_dorks(&no_loc);
        assert!(!dorks_none.iter().any(|d| d.category == "Location Exposure"));
    }
}
