//! The profiles table's filter (`ProfilesFilterProxyModel` over `ProfilesTableModel`'s filter keys): Type,
//! Address (`port=N`, `port=MIN:MAX`, either end open; the effective host too), Name, and the test-results
//! field, whose words must all match: a country of the exit, or a service the check found working;
//! `!word` a refusal or another country; `service+XX` / `service+!XX` the region the service reported.

use std::collections::HashSet;

use serde_json::Value;
use throne_model::Profile;

/// `ProfilesTableModel::ServiceFilterKey`: one service check result; names, words and region lowercase.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceKey {
    /// The check's id and name, its category's id and name.
    pub names: Vec<String>,
    pub words: Vec<String>,
    /// The country code the service reported; empty when unknown.
    pub region: String,
    /// 1 available or partial, -1 restricted or blocked, 0 inconclusive.
    pub state: i8,
}

/// `ProfilesTableModel::FilterKey`.
#[derive(Debug, Clone, Default)]
pub struct Key {
    pub kind: String,
    pub address: String,
    /// The host an endpoint source makes the profile dial; empty when it keeps its own.
    pub effective_address: String,
    pub name: String,
    pub country: String,
    pub services: Vec<ServiceKey>,
    pub port: i64,
}

impl Key {
    /// `makeFilterKey`; `disabled`: the services turned off in Basic Settings.
    pub fn of(p: &Profile, effective: &str, disabled: &[String]) -> Self {
        Self {
            kind: p.profile_type.clone(),
            address: p.outbound.get_address(),
            effective_address: effective.to_owned(),
            name: p.name().to_owned(),
            country: p.test_country.clone(),
            services: service_keys(&p.service_checks, disabled),
            port: i64::from(p.outbound.server_port()),
        }
    }
}

/// `[^\p{L}\p{N}]+`.
fn words_of(name: &str) -> impl Iterator<Item = String> + '_ {
    name.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
}

/// `serviceFilterKeys`: a stored check's services, the ones turned off left out; none for a failed check.
pub fn service_keys(service_checks: &str, disabled: &[String]) -> Vec<ServiceKey> {
    if service_checks.is_empty() {
        return Vec::new();
    }
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(service_checks) else {
        return Vec::new();
    };
    let text = |o: &serde_json::Map<String, Value>, k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    if !text(&root, "error").is_empty() {
        return Vec::new();
    }
    let list = |k: &str| {
        root.get(k)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
    };
    let categories: std::collections::HashMap<String, String> = list("cats")
        .map(|c| (text(c, "id"), text(c, "name")))
        .collect();
    list("checks")
        .filter(|check| !disabled.contains(&text(check, "id")))
        .map(|check| {
            let category = text(check, "cat");
            let state = match text(check, "status").as_str() {
                "available" | "partial" => 1,
                "restricted" | "blocked" => -1,
                _ => 0,
            };
            let mut service = ServiceKey {
                region: text(check, "region").to_lowercase(),
                state,
                ..ServiceKey::default()
            };
            let category_name = categories.get(&category).cloned().unwrap_or_default();
            for name in [
                text(check, "id"),
                text(check, "name"),
                category,
                category_name,
            ] {
                if name.is_empty() {
                    continue;
                }
                let lower = name.to_lowercase();
                service.words.extend(words_of(&lower));
                service.names.push(lower);
            }
            service
        })
        .collect()
}

/// `termPicksService`: two letters could be a country code, so they pick a service only by its exact id or
/// category ("ai"); longer terms also by the start of any word of its names.
pub fn term_picks_service<'a>(
    names: impl IntoIterator<Item = &'a String>,
    words: impl IntoIterator<Item = &'a String>,
    term: &str,
) -> bool {
    if names.into_iter().any(|n| n == term) {
        return true;
    }
    term.chars().count() >= 3 && words.into_iter().any(|w| w.starts_with(term))
}

/// The service names and words of every row of the table (`m_serviceNames`, `m_serviceWords`), so `!ai`
/// on a profile without results does not turn into "not Anguilla" while any row has an AI check.
#[derive(Debug, Default)]
pub struct ServiceIndex {
    names: HashSet<String>,
    words: HashSet<String>,
}

impl ServiceIndex {
    pub fn new<'a>(keys: impl IntoIterator<Item = &'a Key>) -> Self {
        let mut index = Self::default();
        for service in keys.into_iter().flat_map(|k| &k.services) {
            index.names.extend(service.names.iter().cloned());
            index.words.extend(service.words.iter().cloned());
        }
        index
    }

    fn picks(&self, term: &str) -> bool {
        term_picks_service(&self.names, &self.words, term)
    }
}

/// `ProfilesFilterProxyModel::TestTerm`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestTerm {
    pub text: String,
    pub region: String,
    pub refused: bool,
    pub region_negated: bool,
}

/// `setFilters`' test words: lowercase, split on spaces and commas.
pub fn test_terms(test: &str) -> Vec<TestTerm> {
    let lower = test.to_lowercase();
    lower
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .filter_map(|word| {
            let mut term = TestTerm::default();
            let mut word = word;
            if let Some(rest) = word.strip_prefix('!') {
                term.refused = true;
                word = rest;
            }
            if let Some((text, region)) = word.split_once('+') {
                word = text;
                term.region = region.to_owned();
                if let Some(rest) = term.region.strip_prefix('!') {
                    term.region_negated = true;
                    term.region = rest.to_owned();
                }
            }
            term.text = word.to_owned();
            (!term.text.is_empty()).then_some(term)
        })
        .collect()
}

/// `regionMatches`: an unknown region never matches, so a failed region read does not pass as "not RU".
fn region_matches(service: &ServiceKey, term: &TestTerm) -> bool {
    term.region.is_empty()
        || (!service.region.is_empty() && (service.region == term.region) != term.region_negated)
}

/// `testTermMatches`: every service the term picks must work; `!term` needs one of them refused. Unpicked
/// terms fall back to the exit country.
fn test_term_matches(index: &ServiceIndex, key: &Key, term: &TestTerm) -> bool {
    let (mut picked, mut working, mut refusing) = (0, 0, 0);
    for service in &key.services {
        if !term_picks_service(&service.names, &service.words, &term.text) {
            continue;
        }
        picked += 1;
        if !region_matches(service, term) {
            continue;
        }
        match service.state {
            1 => working += 1,
            -1 => refusing += 1,
            _ => {}
        }
    }
    let country_term = term.region.is_empty();
    let country = key.country.to_lowercase();
    if term.refused {
        if refusing > 0 {
            return true;
        }
        return country_term
            && term.text.chars().count() == 2
            && !country.is_empty()
            && !country.contains(&term.text)
            && !index.picks(&term.text);
    }
    if picked > 0 && working == picked {
        return true;
    }
    country_term && country.contains(&term.text)
}

/// The four filter fields as `ProfilesFilterProxyModel` holds them.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub kind: String,
    pub address: String,
    pub name: String,
    pub test: Vec<TestTerm>,
}

impl Filter {
    pub fn new(kind: &str, address: &str, name: &str, test: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            address: address.to_owned(),
            name: name.to_owned(),
            test: test_terms(test),
        }
    }

    /// `hasActiveFilter`: a drop position in a filtered list says nothing about the group's order.
    pub fn active(&self) -> bool {
        !self.kind.is_empty()
            || !self.address.is_empty()
            || !self.name.is_empty()
            || !self.test.is_empty()
    }

    /// `portMatches`: `port=N`, or `port=min:max` with either end open.
    fn port_matches(&self, port: i64) -> bool {
        let val = &self.address["port=".len()..];
        let int = |s: &str| s.trim().parse::<i64>().unwrap_or(0);
        match val.split_once(':') {
            None => !val.is_empty() && port == int(val),
            Some((lo, hi)) => {
                (lo.is_empty() || port >= int(lo)) && (hi.is_empty() || port <= int(hi))
            }
        }
    }

    /// `filterAcceptsRow`.
    pub fn accepts(&self, key: &Key, index: &ServiceIndex) -> bool {
        let has = |hay: &str, needle: &str| hay.to_lowercase().contains(&needle.to_lowercase());
        if !self.address.is_empty() {
            if self.address.starts_with("port=") {
                if !self.port_matches(key.port) {
                    return false;
                }
            } else if !has(&key.address, &self.address)
                && !has(&key.effective_address, &self.address)
            {
                return false;
            }
        }
        if !self.name.is_empty() && !has(&key.name, &self.name) {
            return false;
        }
        if !self.kind.is_empty() && !has(&key.kind, &self.kind) {
            return false;
        }
        self.test
            .iter()
            .all(|term| test_term_matches(index, key, term))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECK: &str = r#"{"at":1700000000,"error":"","cats":[{"id":"ai","name":"AI"},{"id":"video","name":"Video streaming"}],
        "checks":[{"id":"chatgpt","name":"ChatGPT","cat":"ai","status":"available","region":"US"},
                  {"id":"gemini","name":"Google Gemini","cat":"ai","status":"partial","region":"DE"},
                  {"id":"netflix","name":"Netflix","cat":"video","status":"blocked","region":""},
                  {"id":"x","name":"Some Service","cat":"video","status":"weird","region":""}]}"#;

    fn key(country: &str, checks: &str) -> Key {
        let p = throne_model::Profile::new(
            1,
            throne_model::links::parse_link("socks5://1.2.3.4:1080#Home Proxy").unwrap(),
        );
        let mut k = Key::of(&p, "", &[]);
        k.country = country.into();
        k.services = service_keys(checks, &[]);
        k
    }

    fn accepts(filter: &Filter, k: &Key, table: &[&Key]) -> bool {
        filter.accepts(k, &ServiceIndex::new(table.iter().copied()))
    }

    #[test]
    fn type_address_name_and_ports() {
        let k = key("", "");
        let f = |kind: &str, address: &str, name: &str| Filter::new(kind, address, name, "");
        assert!(!f("", "", "").active());
        assert!(f("SOCKS", "1.2.3", "home").accepts(&k, &ServiceIndex::default()));
        assert!(!f("", "", "work").accepts(&k, &ServiceIndex::default()));
        for (address, ok) in [
            ("port=1080", true),
            ("port=1000:2000", true),
            ("port=:1080", true),
            ("port=1081:", false),
            ("port=", false),
            // The host, not the port.
            ("1080", false),
        ] {
            assert_eq!(
                f("", address, "").accepts(&k, &ServiceIndex::default()),
                ok,
                "{address}"
            );
        }
        let mut effective = k.clone();
        effective.effective_address = "edge.example.com".into();
        assert!(f("", "EDGE", "").accepts(&effective, &ServiceIndex::default()));
    }

    #[test]
    fn service_keys_from_a_check() {
        let services = service_keys(CHECK, &["x".to_owned()]);
        assert_eq!(services.len(), 3);
        assert_eq!(
            services[1].names,
            ["gemini", "google gemini", "ai", "ai"].map(String::from)
        );
        assert_eq!(
            services[1].words,
            ["gemini", "google", "gemini", "ai", "ai"].map(String::from)
        );
        assert_eq!((services[1].region.as_str(), services[1].state), ("de", 1));
        assert_eq!(services[2].state, -1);
        assert!(service_keys(r#"{"error":"timeout","checks":[{"id":"a"}]}"#, &[]).is_empty());
        assert!(service_keys("not json", &[]).is_empty());
    }

    #[test]
    fn term_parsing() {
        let terms = test_terms(" !RU, gemini+US  netflix+!de ! ");
        assert_eq!(
            terms,
            [
                TestTerm {
                    text: "ru".into(),
                    refused: true,
                    ..Default::default()
                },
                TestTerm {
                    text: "gemini".into(),
                    region: "us".into(),
                    ..Default::default()
                },
                TestTerm {
                    text: "netflix".into(),
                    region: "de".into(),
                    region_negated: true,
                    ..Default::default()
                },
            ]
        );
        assert!(Filter::new("", "", "", " , ").test.is_empty());
        assert!(Filter::new("", "", "", "x").active());
    }

    #[test]
    fn countries_and_services() {
        let us = key("US", CHECK);
        let ru = key("RU", "");
        let none = key("", "");
        let table = [&us, &ru, &none];
        let f = |test: &str| Filter::new("", "", "", test);
        // A country of the exit.
        assert!(accepts(&f("us"), &us, &table));
        assert!(!accepts(&f("us"), &ru, &table));
        // A working service, by id, name word prefix or category.
        assert!(accepts(&f("chatgpt"), &us, &table));
        assert!(accepts(&f("goog"), &us, &table));
        assert!(accepts(&f("ai"), &us, &table));
        assert!(!accepts(&f("chatgpt"), &ru, &table));
        // A refused service does not count as working; "!netflix" finds the refusal.
        assert!(!accepts(&f("netflix"), &us, &table));
        assert!(accepts(&f("!netflix"), &us, &table));
        assert!(!accepts(&f("!chatgpt"), &us, &table));
        // Every service a term picks must work: "video" holds the blocked Netflix.
        assert!(!accepts(&f("video"), &us, &table));
        // Regions.
        assert!(accepts(&f("gemini+de"), &us, &table));
        assert!(!accepts(&f("gemini+us"), &us, &table));
        assert!(accepts(&f("gemini+!us"), &us, &table));
        // An unknown region never matches.
        assert!(!accepts(&f("!netflix+!us"), &us, &table));
        // "!RU": another country; a profile without a country is not "not RU".
        assert!(accepts(&f("!ru"), &us, &table));
        assert!(!accepts(&f("!ru"), &ru, &table));
        assert!(!accepts(&f("!ru"), &none, &table));
        // "!ai" names a service somewhere in the table, so it is no country.
        assert!(!accepts(&f("!ai"), &ru, &table));
        assert!(accepts(&f("!ai"), &ru, &[&ru]));
        // All words must match.
        assert!(accepts(&f("us chatgpt"), &us, &table));
        assert!(!accepts(&f("us netflix"), &us, &table));
    }
}
