//! URI matching for auto-filling logins into web pages and apps.
//!
//! Each login URI specifies a match rule compatible with Bitwarden:
//!
//! - **Base domain** (default): same registrable domain (`example.com` for `login.example.com`)
//!   or domains listed in account/global equivalent domain groups.
//! - **Host**: identical hostname and explicit port (if specified).
//! - **Starts with** / **Exact**: prefix or full URL match.
//! - **Regular expression**: case-insensitive regex search against the target URI.
//! - **Never**: stored for reference only; never matched.
//!
//! Two security tightenings go beyond Bitwarden's baseline rules:
//!
//! - Domain and host matching require both URIs to be HTTP(S) websites, preventing non-web
//!   URIs like `androidapp://com.squareup.cash` from matching public domains (`squareup.cash`).
//! - `StartsWith` also requires the same scheme, host, and port so `https://example.com` does
//!   not prefix-match `https://example.com.evil.net/`.
//!
//! Clients handle platform delivery (for example, the macOS AutoFill extension or browser
//! extension).

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::model::{FillFacts, ItemKind, ItemSummary, UriMatch};

/// Target page or service requesting a login.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum FillTarget {
    /// Full page URL, e.g. `https://example.com/login`.
    Url(String),
    /// Domain name for an app or site, e.g. `example.com`.
    Domain(String),
}

impl FillTarget {
    /// Returns the URL string to match against login URIs (domains become `https://<domain>`).
    fn address(&self) -> Cow<'_, str> {
        match self {
            FillTarget::Url(address) => Cow::Borrowed(address.trim()),
            FillTarget::Domain(domain) => Cow::Owned(format!("https://{}", domain.trim())),
        }
    }
}

/// Non-secret summary of a login offered for auto-fill.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillCandidate {
    /// Vault item ID.
    pub id: String,
    /// Item name.
    pub name: String,
    /// Username, if present.
    pub username: Option<String>,
    /// Whether the login has a password.
    pub has_password: bool,
    /// Whether the login has a TOTP authenticator key.
    pub has_code: bool,
    /// Whether the item requires master password reprompt.
    pub reprompt: bool,
}

/// Non-secret credential index entry exported to OS AutoFill providers (e.g., macOS
/// `ASCredentialIdentityStore`). See [`crate::Core::fill_identities`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillIdentity {
    /// Vault item ID used to retrieve the credential when selected.
    pub id: String,
    /// Associated website URL or domain.
    pub service: FillTarget,
    /// Login username.
    pub username: String,
    /// Whether the login has a TOTP authenticator key.
    pub has_code: bool,
}

/// Kind of credential requested during auto-fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FillWanted {
    /// Username and password (if the login also has TOTP, the app offers the code separately).
    Password,
    /// Current TOTP verification code.
    Code,
}

/// Decrypted credentials returned for auto-fill. Intentionally omits `Debug` and zeroizes all
/// fields on drop.
#[derive(Clone, Serialize, Deserialize)]
pub struct FillCredential {
    /// Username (may be empty).
    pub username: String,
    /// Password (may be empty).
    pub password: String,
    /// Current TOTP code, if the login has an authenticator key.
    pub code: Option<String>,
}

impl Drop for FillCredential {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.username.zeroize();
        self.password.zeroize();
        self.code.zeroize();
    }
}

/// Groups of equivalent domains (both user-defined and server-provided global groups).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Equivalents(Vec<Vec<String>>);

impl Equivalents {
    /// Parses the `domains` object from a sync response (`equivalentDomains` and non-excluded
    /// `globalEquivalentDomains`). Malformed entries are ignored.
    pub(crate) fn from_sync(domains: Option<&serde_json::Value>) -> Self {
        let group = |value: &serde_json::Value| -> Option<Vec<String>> {
            let names: Vec<String> = value
                .as_array()?
                .iter()
                .filter_map(|name| name.as_str())
                .map(|name| name.trim().to_lowercase())
                .filter(|name| !name.is_empty())
                .collect();
            (names.len() > 1).then_some(names)
        };
        let mut groups = Vec::new();
        let Some(domains) = domains else {
            return Self(groups);
        };
        // Servers send these keys in either camelCase or PascalCase.
        let field = |object: &serde_json::Value, name: &str| -> Option<serde_json::Value> {
            let mut capitalised = name.to_owned();
            capitalised[..1].make_ascii_uppercase();
            object
                .get(name)
                .or_else(|| object.get(capitalised))
                .cloned()
        };
        if let Some(own) = field(domains, "equivalentDomains") {
            groups.extend(own.as_array().into_iter().flatten().filter_map(group));
        }
        if let Some(global) = field(domains, "globalEquivalentDomains") {
            for entry in global.as_array().into_iter().flatten() {
                let excluded = field(entry, "excluded").and_then(|it| it.as_bool());
                if excluded != Some(true) {
                    groups.extend(field(entry, "domains").as_ref().and_then(group));
                }
            }
        }
        Self(groups)
    }

    /// Returns `true` if `one` and `other` are identical or belong to the same equivalent group.
    fn same_site(&self, one: &str, other: &str) -> bool {
        one == other
            || self.0.iter().any(|group| {
                group.iter().any(|name| name == one) && group.iter().any(|name| name == other)
            })
    }
}

/// Parses a URI string, prepending `http://` when no scheme is present. Rejects bare email
/// addresses (strings without `://` that parse with a username/userinfo component).
fn read(address: &str) -> Option<Url> {
    let address = address.trim();
    if address.contains("://") {
        Url::parse(address).ok()
    } else {
        Url::parse(&format!("http://{address}"))
            .ok()
            .filter(|url| url.username().is_empty() && url.password().is_none())
    }
}

/// Returns `true` for `http` and `https` URLs, excluding app URIs (`androidapp://`), `mailto:`,
/// `javascript:`, etc.
fn is_web(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}

/// Returns `true` if two URLs share the same scheme, host, and effective port.
fn same_origin(address: &str, target: &str) -> bool {
    let (Ok(saved), Ok(asked)) = (Url::parse(address), Url::parse(target)) else {
        return false;
    };
    saved.host().is_some()
        && saved.scheme() == asked.scheme()
        && saved.host() == asked.host()
        && saved.port_or_known_default() == asked.port_or_known_default()
}

/// Returns a safe `http://` or `https://` URL to open in a browser, or `None` for non-web URIs.
///
/// Only HTTP(S) URLs with a valid host are allowed so untrusted vault data cannot invoke
/// arbitrary OS URI handlers (e.g., `file:`, `javascript:`, custom app schemes). Schemeless
/// hostnames (dotted domains, `localhost`, or IP addresses) default to `https://`.
pub(crate) fn web_address(address: &str) -> Option<String> {
    let address = address.trim();
    let url = read(address).filter(is_web)?;
    if address.contains("://") {
        return url.host().map(|_| address.to_owned());
    }
    let names_a_site = match url.host()? {
        Host::Domain(name) => name.contains('.') || name.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(_) | Host::Ipv6(_) => true,
    };
    // Ensure any colon in a schemeless input is a port or IPv6 literal, not a slashless scheme
    // like `x-apple.systempreferences:`.
    let host_and_port = address.split(['/', '?', '#']).next().unwrap_or_default();
    let colon_is_a_ports =
        !host_and_port.contains(':') || url.port().is_some() || host_and_port.starts_with('[');
    (names_a_site && colon_is_a_ports).then(|| format!("https://{address}"))
}

/// Returns the lowercase host without any trailing dot.
fn host_of(url: &Url) -> Option<String> {
    Some(match url.host()? {
        Host::Domain(name) => name.trim_end_matches('.').to_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    })
    .filter(|host| !host.is_empty())
}

/// Returns the registrable domain via the Public Suffix List (e.g., `example.co.uk` for
/// `www.example.co.uk`), or the bare host for IP addresses, `localhost`, and private hosts.
fn site_of(url: &Url) -> Option<String> {
    let host = host_of(url)?;
    if matches!(url.host(), Some(Host::Domain(_)))
        && host != "localhost"
        && let Some(domain) = psl::domain_str(&host)
    {
        return Some(domain.to_owned());
    }
    Some(host)
}

/// Extracts the registrable domain (or host) for a website address, with or without a scheme.
/// Used for site-level settings such as `Settings::browser_never_saves`.
pub(crate) fn site(address: &str) -> Option<String> {
    let url = read(address)?;
    is_web(&url).then(|| site_of(&url)).flatten()
}

/// Excludes user-controlled script hosting subdomains from base-domain matching.
///
/// `script.google.com` hosts untrusted user scripts and must not receive Google (or equivalent
/// YouTube/Gmail) logins via domain matching; explicit `UriMatch::Host` entries still match.
fn is_set_apart(target_host: &str) -> bool {
    target_host == "script.google.com"
}

/// Evaluates whether a saved login URI matches `target` under the given [`UriMatch`] rule.
pub(crate) fn is_for(
    address: &str,
    matching: UriMatch,
    target: &str,
    equivalents: &Equivalents,
) -> bool {
    let address = address.trim();
    let target = target.trim();
    if address.is_empty() || target.is_empty() {
        return false;
    }
    match matching {
        UriMatch::Default | UriMatch::Domain => {
            let (Some(saved), Some(asked)) = (read(address), read(target)) else {
                return false;
            };
            if !is_web(&saved) || !is_web(&asked) {
                return false;
            }
            let (Some(saved_site), Some(asked_site), Some(asked_host)) =
                (site_of(&saved), site_of(&asked), host_of(&asked))
            else {
                return false;
            };
            equivalents.same_site(&saved_site, &asked_site) && !is_set_apart(&asked_host)
        }
        UriMatch::Host => {
            let (Some(saved), Some(asked)) = (read(address), read(target)) else {
                return false;
            };
            // `Url::port()` normalizes default ports (80/443) to `None`.
            is_web(&saved)
                && is_web(&asked)
                && host_of(&saved).is_some()
                && host_of(&saved) == host_of(&asked)
                && saved.port() == asked.port()
        }
        // Require the same origin so prefix matching cannot cross into another host or port.
        UriMatch::StartsWith => target.starts_with(address) && same_origin(address, target),
        // Ignore trailing slashes for exact comparison.
        UriMatch::Exact => address.trim_end_matches('/') == target.trim_end_matches('/'),
        UriMatch::RegularExpression => regex_lite::RegexBuilder::new(address)
            .case_insensitive(true)
            .build()
            .is_ok_and(|pattern| pattern.is_match(target)),
        UriMatch::Never => false,
    }
}

/// Returns `true` if the item is a non-trashed login with at least a username or password.
pub(crate) fn can_fill(summary: &ItemSummary, facts: &FillFacts) -> bool {
    summary.kind == ItemKind::Login
        && !summary.trashed
        && (facts.has_password || summary.username.as_deref().is_some_and(|it| !it.is_empty()))
}

/// Returns `true` if this login matches any of `targets`.
pub(crate) fn offers(
    summary: &ItemSummary,
    facts: &FillFacts,
    targets: &[FillTarget],
    equivalents: &Equivalents,
) -> bool {
    can_fill(summary, facts)
        && targets.iter().any(|target| {
            let target = target.address();
            summary
                .uris
                .iter()
                .zip(&facts.matches)
                .any(|(address, matching)| is_for(address, *matching, &target, equivalents))
        })
}

/// Returns `true` if this fillable login matches the lowercase search substring `needle`.
pub(crate) fn finds(summary: &ItemSummary, facts: &FillFacts, needle: &str) -> bool {
    can_fill(summary, facts) && summary.mentions(needle)
}

/// Builds a [`FillCandidate`] from an item summary and its fill metadata.
pub(crate) fn candidate(summary: &ItemSummary, facts: &FillFacts) -> FillCandidate {
    FillCandidate {
        id: summary.id.clone(),
        name: summary.name.clone(),
        username: summary.username.clone().filter(|it| !it.is_empty()),
        has_password: facts.has_password,
        has_code: facts.has_code,
        reprompt: facts.reprompt,
    }
}

/// Builds OS AutoFill identity entries for a login (one per distinct matching website URI).
///
/// Requires both a username and password. Domain/host-matched URIs export their hostname;
/// `StartsWith` and `Exact` URIs export the full URL; regex, `Never`, and non-web URIs are
/// skipped.
pub(crate) fn identities(summary: &ItemSummary, facts: &FillFacts) -> Vec<FillIdentity> {
    let Some(username) = summary.username.clone().filter(|it| !it.is_empty()) else {
        return Vec::new();
    };
    if !can_fill(summary, facts) || !facts.has_password {
        return Vec::new();
    }
    let mut services: Vec<FillTarget> = Vec::new();
    for (address, matching) in summary.uris.iter().zip(&facts.matches) {
        let Some(url) = read(address) else { continue };
        if !matches!(url.scheme(), "http" | "https") {
            continue;
        }
        let service = match matching {
            UriMatch::Default | UriMatch::Domain | UriMatch::Host => {
                host_of(&url).map(FillTarget::Domain)
            }
            UriMatch::StartsWith | UriMatch::Exact => Some(FillTarget::Url(url.to_string())),
            UriMatch::RegularExpression | UriMatch::Never => None,
        };
        if let Some(service) = service
            && !services.contains(&service)
        {
            services.push(service);
        }
    }
    services
        .into_iter()
        .map(|service| FillIdentity {
            id: summary.id.clone(),
            service,
            username: username.clone(),
            has_code: facts.has_code,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn none() -> Equivalents {
        Equivalents::default()
    }

    fn login(
        name: &str,
        username: Option<&str>,
        uris: &[(&str, UriMatch)],
    ) -> (ItemSummary, FillFacts) {
        let summary = ItemSummary {
            id: format!("id-{name}"),
            name: name.to_owned(),
            kind: ItemKind::Login,
            username: username.map(str::to_owned),
            folder: None,
            organization: None,
            uris: uris.iter().map(|(uri, _)| (*uri).to_owned()).collect(),
            favorite: false,
            trashed: false,
            collection_ids: Vec::new(),
        };
        let facts = FillFacts {
            matches: uris.iter().map(|(_, matching)| *matching).collect(),
            has_password: true,
            has_code: false,
            reprompt: false,
            holds_passkey: false,
            passkeys: Vec::new(),
        };
        (summary, facts)
    }

    #[test]
    fn by_domain_is_the_registrable_domain_whatever_the_host_the_scheme_or_the_port() {
        for matching in [UriMatch::Default, UriMatch::Domain] {
            let is = |saved: &str, asked: &str| is_for(saved, matching, asked, &none());
            assert!(is(
                "https://example.com",
                "https://example.com/login?next=1"
            ));
            assert!(is(
                "https://www.example.com/a",
                "https://login.example.com:8443/b"
            ));
            assert!(is("http://example.com", "https://EXAMPLE.com"));
            // Saved without a scheme.
            assert!(is("example.com", "https://accounts.example.com"));
            assert!(is("example.com/login", "https://example.com"));
            // Multi-label and private public suffixes (e.g. `.co.uk`, `.github.io`).
            assert!(is(
                "https://www.example.co.uk",
                "https://shop.example.co.uk"
            ));
            assert!(!is("https://example.co.uk", "https://other.co.uk"));
            assert!(!is("https://one.github.io", "https://two.github.io"));
            assert!(is("https://one.github.io", "https://one.github.io/page"));
            // Different domains sharing only a prefix or suffix.
            assert!(!is("https://example.com", "https://notexample.com"));
            assert!(!is("https://example.com", "https://example.com.evil.net"));
            assert!(!is("https://example.com", "https://example.org"));
        }
    }

    #[test]
    fn by_domain_an_address_or_a_machine_without_a_domain_is_its_own() {
        let is = |saved: &str, asked: &str| is_for(saved, UriMatch::Default, asked, &none());
        // Ports are ignored for domain matching.
        assert!(is("http://localhost:3000", "http://localhost:8080/app"));
        assert!(is("http://192.168.1.10:8080", "https://192.168.1.10"));
        assert!(!is("http://192.168.1.10", "http://192.168.1.11"));
        assert!(is("http://[::1]:8080", "http://[::1]/"));
        assert!(is("http://nas", "http://nas/login"));
        assert!(!is("http://nas", "http://printer"));
        // Unlisted private TLDs match on their last two labels.
        assert!(is("http://router.lan", "http://router.lan/status"));
        // Empty or invalid addresses never match.
        assert!(!is("", "https://example.com"));
        assert!(!is("https://example.com", ""));
        assert!(!is("https://", "https://example.com"));
    }

    #[test]
    fn domains_that_are_equivalent_are_one_another_by_domain_and_no_other_way() {
        let equivalents = Equivalents::from_sync(Some(&json!({
            "equivalentDomains": [["example.com", "example.net"], ["alone.example"], null],
            "globalEquivalentDomains": [
                {"type": 1, "domains": ["Youtube.com", "google.com", "gmail.com"], "excluded": false},
                {"type": 2, "domains": ["apple.com", "icloud.com"], "excluded": true},
                {"type": 3, "domains": "not a list"},
            ],
        })));
        let is = |saved: &str, matching, asked: &str| is_for(saved, matching, asked, &equivalents);
        assert!(is(
            "https://example.com",
            UriMatch::Default,
            "https://login.example.net"
        ));
        assert!(is(
            "https://accounts.google.com",
            UriMatch::Domain,
            "https://www.youtube.com"
        ));
        // Excluded global groups do not match.
        assert!(!is(
            "https://apple.com",
            UriMatch::Default,
            "https://icloud.com"
        ));
        // Separate groups do not match across each other.
        assert!(!is(
            "https://example.com",
            UriMatch::Default,
            "https://gmail.com"
        ));
        // Equivalents apply only to domain matching.
        assert!(!is(
            "https://example.com",
            UriMatch::Host,
            "https://example.net"
        ));
        assert!(!is(
            "https://example.com",
            UriMatch::Exact,
            "https://example.net"
        ));
        // PascalCase keys are supported; missing/null domains produce an empty table.
        let capitals = Equivalents::from_sync(Some(&json!({
            "EquivalentDomains": [["a.example", "b.example"]],
            "GlobalEquivalentDomains": [{"Domains": ["c.example", "d.example"], "Excluded": false}],
        })));
        assert!(is_for(
            "http://a.example",
            UriMatch::Default,
            "http://b.example",
            &capitals
        ));
        assert!(is_for(
            "http://c.example",
            UriMatch::Default,
            "http://d.example",
            &capitals
        ));
        assert_eq!(Equivalents::from_sync(None), none());
        assert_eq!(Equivalents::from_sync(Some(&json!(null))), none());
    }

    #[test]
    fn a_google_login_is_not_for_a_script_that_anyone_can_publish_there() {
        let is = |saved: &str, asked: &str| is_for(saved, UriMatch::Default, asked, &none());
        assert!(is("https://accounts.google.com", "https://mail.google.com"));
        assert!(!is(
            "https://accounts.google.com",
            "https://script.google.com/macros/x"
        ));
        // Explicit Host matching still allows script.google.com.
        assert!(is_for(
            "https://script.google.com",
            UriMatch::Host,
            "https://script.google.com/macros/x",
            &none()
        ));
        // Equivalent Google domains (YouTube, Gmail) are also blocked on script.google.com.
        let googles = Equivalents::from_sync(Some(&json!({
            "GlobalEquivalentDomains": [
                {"Domains": ["youtube.com", "google.com", "gmail.com"], "Excluded": false}
            ],
        })));
        let is = |saved: &str, asked: &str| is_for(saved, UriMatch::Default, asked, &googles);
        assert!(is("https://www.youtube.com", "https://accounts.google.com"));
        assert!(!is(
            "https://www.youtube.com",
            "https://script.google.com/macros/x"
        ));
        assert!(!is(
            "https://mail.gmail.com",
            "https://script.google.com/macros/x"
        ));
    }

    #[test]
    fn by_host_is_the_host_and_the_port_and_not_the_scheme() {
        let is = |saved: &str, asked: &str| is_for(saved, UriMatch::Host, asked, &none());
        assert!(is(
            "https://login.example.com",
            "https://login.example.com/path"
        ));
        assert!(is("http://login.example.com", "https://LOGIN.example.com"));
        assert!(!is("https://login.example.com", "https://www.example.com"));
        assert!(!is("https://example.com", "https://login.example.com"));
        // Non-default ports must match; default ports (e.g., 443 for https) are normalized.
        assert!(is("https://example.com:8443", "https://example.com:8443/x"));
        assert!(!is("https://example.com:8443", "https://example.com"));
        assert!(!is("https://example.com", "https://example.com:8443"));
        assert!(is("https://example.com:443", "https://example.com"));
        assert!(is("localhost:3000", "http://localhost:3000/app"));
        assert!(!is("localhost:3000", "http://localhost:3001"));
    }

    #[test]
    fn by_its_beginning_and_as_a_whole_the_address_is_taken_as_it_is_written() {
        let begins = |saved: &str, asked: &str| is_for(saved, UriMatch::StartsWith, asked, &none());
        assert!(begins(
            "https://example.com/app",
            "https://example.com/app/login"
        ));
        assert!(!begins(
            "https://example.com/app",
            "https://example.com/other"
        ));
        assert!(!begins("https://example.com/app", "http://example.com/app"));
        assert!(!begins("example.com", "https://example.com"));
        // Prefix matching must not cross host or port boundaries.
        assert!(!begins(
            "https://example.com",
            "https://example.com.evil.net/login"
        ));
        assert!(!begins(
            "https://example.com",
            "https://example.com@evil.net/"
        ));
        assert!(!begins("https://example.com", "https://example.com:8443/"));
        assert!(!begins("https://exam", "https://example.com/"));
        assert!(begins("https://example.com", "https://example.com/login"));
        assert!(begins(
            "https://example.com:443/a",
            "https://example.com:443/a/b"
        ));

        let whole = |saved: &str, asked: &str| is_for(saved, UriMatch::Exact, asked, &none());
        assert!(whole(
            "https://example.com/login",
            "https://example.com/login"
        ));
        assert!(!whole(
            "https://example.com/login",
            "https://example.com/login?x=1"
        ));
        assert!(!whole(
            "https://example.com/login",
            "https://example.com/Login"
        ));
        // Trailing slashes are ignored.
        assert!(whole("https://example.com", "https://example.com/"));
        assert!(whole("https://example.com/", "https://example.com"));
    }

    #[test]
    fn only_a_websites_address_is_something_for_a_browser_to_open() {
        let opens = |address: &str| web_address(address);
        assert_eq!(
            opens("https://example.com/login").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(
            opens(" http://example.com ").as_deref(),
            Some("http://example.com")
        );
        assert_eq!(
            opens("HTTPS://Example.com").as_deref(),
            Some("HTTPS://Example.com")
        );
        // Schemeless website addresses default to https://.
        assert_eq!(
            opens("example.com/login").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(
            opens("localhost:3000").as_deref(),
            Some("https://localhost:3000")
        );
        assert_eq!(opens("192.168.1.1").as_deref(), Some("https://192.168.1.1"));
        assert_eq!(
            opens("[::1]:8080/x").as_deref(),
            Some("https://[::1]:8080/x")
        );
        // Non-HTTP(S) schemes and invalid addresses are rejected.
        for other in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "javascript://example.com/%0Aalert(1)",
            "androidapp://com.example",
            "ssh://example.com",
            "mailto:someone@example.com",
            "someone@example.com",
            "x-apple.systempreferences:",
            "tel:+15551234567",
            "com.example.app:",
            "https://",
            "",
            "not an address",
            "router",
        ] {
            assert_eq!(opens(other), None, "{other:?}");
        }
    }

    #[test]
    fn an_address_that_is_not_a_websites_is_not_compared_as_one() {
        for matching in [UriMatch::Default, UriMatch::Domain, UriMatch::Host] {
            let is = |saved: &str, asked: &str| is_for(saved, matching, asked, &none());
            // Mobile app URIs must not match public web domains sharing the same tail labels.
            assert!(!is(
                "androidapp://com.squareup.cash",
                "https://squareup.cash/"
            ));
            assert!(!is(
                "androidapp://com.valvesoftware.android.steam.community",
                "https://steam.community/"
            ));
            assert!(!is(
                "androidapp://com.google.android.apps.photos",
                "https://apps.photos/"
            ));
            assert!(!is("iosapp://com.example.bank", "https://example.bank/"));
            assert!(!is(
                "androidapp://com.squareup.cash",
                "https://com.squareup.cash/"
            ));
            // Email addresses and non-HTTP schemes never match web targets.
            assert!(!is("mailto:user@example.com", "https://example.com/"));
            assert!(!is("user@example.com", "https://example.com/"));
            assert!(!is("ftp://example.com", "https://example.com/"));
            // The target itself must also be HTTP(S).
            assert!(!is(
                "https://example.com",
                "javascript://example.com/%0Aalert(1)"
            ));
            assert!(!is("https://example.com", "ftp://example.com/"));
            assert!(!is("https://example.com", "file://example.com/x"));
            // HTTP(S) and schemeless web URLs still match normally.
            assert!(is("https://example.com", "https://example.com/"));
            assert!(is("example.com", "http://example.com/"));
        }
    }

    #[test]
    fn a_pattern_is_looked_for_anywhere_in_the_address_whatever_its_case() {
        let is =
            |saved: &str, asked: &str| is_for(saved, UriMatch::RegularExpression, asked, &none());
        assert!(is(
            r"^https://[a-z]+\.example\.com/",
            "https://shop.example.com/cart"
        ));
        assert!(is(
            r"^https://[a-z]+\.example\.com/",
            "HTTPS://SHOP.EXAMPLE.COM/cart"
        ));
        assert!(!is(
            r"^https://[a-z]+\.example\.com/",
            "https://shop1.example.com/cart"
        ));
        assert!(is(r"example\.(com|net)", "https://www.example.net/x"));
        // Invalid or unsupported regex patterns simply do not match.
        assert!(!is(r"(unclosed", "https://example.com"));
        assert!(!is(r"(?=lookahead)", "https://example.com"));
    }

    #[test]
    fn an_address_that_is_never_matched_is_not() {
        assert!(!is_for(
            "https://example.com",
            UriMatch::Never,
            "https://example.com",
            &none()
        ));
    }

    #[test]
    fn a_login_is_offered_where_any_of_its_addresses_is_for_any_of_what_asks() {
        let (summary, facts) = login(
            "Example",
            Some("me@example.com"),
            &[
                ("https://old.example", UriMatch::Never),
                ("https://example.com", UriMatch::Default),
            ],
        );
        let url = |address: &str| FillTarget::Url(address.to_owned());
        let domain = |name: &str| FillTarget::Domain(name.to_owned());
        assert!(offers(
            &summary,
            &facts,
            &[url("https://www.example.com/login")],
            &none()
        ));
        // Domain targets match as HTTPS sites.
        assert!(offers(&summary, &facts, &[domain("example.com")], &none()));
        assert!(offers(
            &summary,
            &facts,
            &[domain("other.org"), domain("example.com")],
            &none()
        ));
        assert!(!offers(
            &summary,
            &facts,
            &[url("https://old.example")],
            &none()
        ));
        assert!(!offers(&summary, &facts, &[], &none()));

        // Trashed items, non-logins, and empty logins are never offered.
        let mut trashed = summary.clone();
        trashed.trashed = true;
        assert!(!offers(&trashed, &facts, &[domain("example.com")], &none()));
        let mut note = summary.clone();
        note.kind = ItemKind::SecureNote;
        assert!(!offers(&note, &facts, &[domain("example.com")], &none()));
        let mut empty = summary.clone();
        empty.username = None;
        let nothing = FillFacts {
            has_password: false,
            ..facts.clone()
        };
        assert!(!offers(&empty, &nothing, &[domain("example.com")], &none()));
        // Either a password alone or a username alone is enough to offer.
        assert!(offers(&empty, &facts, &[domain("example.com")], &none()));
        assert!(offers(
            &summary,
            &nothing,
            &[domain("example.com")],
            &none()
        ));

        assert_eq!(
            candidate(&summary, &facts),
            FillCandidate {
                id: "id-Example".into(),
                name: "Example".into(),
                username: Some("me@example.com".into()),
                has_password: true,
                has_code: false,
                reprompt: false,
            }
        );
        assert!(finds(&summary, &facts, "exam"));
        assert!(finds(&summary, &facts, "old.example"));
        assert!(!finds(&summary, &facts, "nothing like it"));
        assert!(!finds(&trashed, &facts, "exam"));
    }

    #[test]
    fn the_system_is_told_where_a_login_belongs_once_for_each_place() {
        let (summary, mut facts) = login(
            "Example",
            Some("me@example.com"),
            &[
                ("https://Login.Example.com/start", UriMatch::Default),
                ("login.example.com", UriMatch::Host),
                ("https://example.org:8443/app", UriMatch::StartsWith),
                ("https://example.net/exact", UriMatch::Exact),
                (r"^https://.*\.example\.io", UriMatch::RegularExpression),
                ("https://never.example", UriMatch::Never),
                ("androidapp://com.example", UriMatch::Default),
            ],
        );
        facts.has_code = true;
        let told = identities(&summary, &facts);
        assert_eq!(
            told.iter().map(|it| it.service.clone()).collect::<Vec<_>>(),
            [
                FillTarget::Domain("login.example.com".into()),
                FillTarget::Url("https://example.org:8443/app".into()),
                FillTarget::Url("https://example.net/exact".into()),
            ]
        );
        assert!(
            told.iter()
                .all(|it| it.id == "id-Example" && it.username == "me@example.com" && it.has_code)
        );

        // Identities require both a non-empty username and a password, and exclude trashed items.
        let mut nameless = summary.clone();
        nameless.username = Some(String::new());
        assert!(identities(&nameless, &facts).is_empty());
        let without = FillFacts {
            has_password: false,
            ..facts.clone()
        };
        assert!(identities(&summary, &without).is_empty());
        let mut trashed = summary.clone();
        trashed.trashed = true;
        assert!(identities(&trashed, &facts).is_empty());
    }
}
