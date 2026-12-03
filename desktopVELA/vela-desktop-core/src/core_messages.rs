//! Translates text produced by VELA's Rust core (errors, toasts, statuses)
//! with the shared catalogue in `i18n/catalogue/core-messages.json`.
//!
//! The core keeps producing English. A catalogue key is the Rust format
//! string, e.g. `"Sync failed: {e}"`; each placeholder matches any text, and
//! the matched values are translated too, since they are often another core
//! message. The same catalogue is used by the other apps; the desktop UIs
//! pass in whether they currently show French.

use std::collections::HashMap;
use std::sync::LazyLock;

const MAX_DEPTH: usize = 3;

struct Template {
    /// The text between placeholders; one more than `tokens`.
    literals: Vec<String>,
    tokens: Vec<String>,
    french: String,
    literal_len: usize,
}

struct Catalogue {
    exact: HashMap<String, String>,
    templates: Vec<Template>,
}

static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("../../../i18n/catalogue/core-messages.json"))
            .expect("i18n/catalogue/core-messages.json is valid JSON");
    let mut exact = HashMap::new();
    let mut templates = Vec::new();
    if let Some(entries) = json.get("fr").and_then(|fr| fr.as_object()) {
        for (english, french) in entries {
            let Some(french) = french.as_str() else {
                continue;
            };
            let (literals, tokens) = split_placeholders(english);
            if tokens.is_empty() {
                exact.insert(english.clone(), french.to_string());
            } else {
                let literal_len = literals.iter().map(String::len).sum();
                templates.push(Template {
                    literals,
                    tokens,
                    french: french.to_string(),
                    literal_len,
                });
            }
        }
    }
    // Most specific first: "Sync failed: {e}" before "{e}".
    templates.sort_by(|a, b| b.literal_len.cmp(&a.literal_len));
    Catalogue { exact, templates }
});

/// Splits `"a {x} b {}"` into literals `["a ", " b ", ""]` and tokens
/// `["{x}", "{}"]`.
fn split_placeholders(text: &str) -> (Vec<String>, Vec<String>) {
    let mut literals = Vec::new();
    let mut tokens = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        let token = &rest[start..start + len + 1];
        if token[1..].contains('{') {
            break;
        }
        literals.push(rest[..start].to_string());
        tokens.push(token.to_string());
        rest = &rest[start + len + 1..];
    }
    literals.push(rest.to_string());
    (literals, tokens)
}

/// Matches `text` against literals with a non-empty capture between each
/// pair, shortest captures first (like the regex `^a(.+?)b(.+?)c$`).
fn capture<'a>(literals: &[String], text: &'a str) -> Option<Vec<&'a str>> {
    let rest = text.strip_prefix(literals[0].as_str())?;
    let mut values = Vec::new();
    if capture_rest(&literals[1..], rest, &mut values) {
        Some(values)
    } else {
        None
    }
}

fn capture_rest<'a>(literals: &[String], text: &'a str, values: &mut Vec<&'a str>) -> bool {
    let Some((next, remaining)) = literals.split_first() else {
        return text.is_empty();
    };
    let mut from = 1;
    while from <= text.len() {
        if !text.is_char_boundary(from) {
            from += 1;
            continue;
        }
        let candidate = if remaining.is_empty() {
            // Last placeholder: it takes everything up to the final literal.
            text.len()
                .checked_sub(next.len())
                .filter(|&end| end >= from && text.is_char_boundary(end) && text[end..] == **next)
        } else {
            text[from..].find(next.as_str()).map(|offset| from + offset)
        };
        let Some(end) = candidate else {
            return false;
        };
        values.push(&text[..end]);
        if capture_rest(remaining, &text[end + next.len()..], values) {
            return true;
        }
        values.pop();
        if remaining.is_empty() {
            return false;
        }
        from = end + 1;
    }
    false
}

fn translate(message: &str, depth: usize) -> String {
    let catalogue = &*CATALOGUE;
    if let Some(french) = catalogue.exact.get(message) {
        return french.clone();
    }
    if depth >= MAX_DEPTH {
        return message.to_string();
    }
    for template in &catalogue.templates {
        let Some(values) = capture(&template.literals, message) else {
            continue;
        };
        let values: Vec<String> = values.iter().map(|v| translate(v, depth + 1)).collect();
        let mut named: HashMap<&str, &str> = HashMap::new();
        let mut positional = Vec::new();
        for (token, value) in template.tokens.iter().zip(&values) {
            if token == "{}" {
                positional.push(value.as_str());
            } else {
                named.entry(token.as_str()).or_insert(value.as_str());
            }
        }
        let (literals, tokens) = split_placeholders(&template.french);
        let mut out = String::new();
        let mut next = 0;
        for (index, literal) in literals.iter().enumerate() {
            out.push_str(literal);
            if let Some(token) = tokens.get(index) {
                let value = if token == "{}" {
                    next += 1;
                    positional.get(next - 1).copied()
                } else {
                    named.get(token.as_str()).copied()
                };
                out.push_str(value.unwrap_or(token));
            }
        }
        return out;
    }
    message.to_string()
}

/// `message` in French when `french` is set and the catalogue knows it;
/// otherwise unchanged.
pub fn localize(message: &str, french: bool) -> String {
    if french && !message.is_empty() {
        translate(message, 0)
    } else {
        message.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn literals(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    #[test]
    fn splits_named_and_positional_placeholders() {
        let (lits, tokens) = split_placeholders("Filled {base_domain} for {}");
        assert_eq!(lits, literals(&["Filled ", " for ", ""]));
        assert_eq!(tokens, vec!["{base_domain}".to_string(), "{}".to_string()]);
    }

    #[test]
    fn captures_shortest_then_backtracks() {
        let lits = literals(&["a ", " b ", " c"]);
        assert_eq!(capture(&lits, "a x b y b z c"), Some(vec!["x", "y b z"]));
        assert_eq!(capture(&lits, "a x c"), None);
        let tail = literals(&["Sync failed: ", ""]);
        assert_eq!(capture(&tail, "Sync failed: oops"), Some(vec!["oops"]));
        assert_eq!(capture(&tail, "Sync failed: "), None);
    }

    #[test]
    fn translates_from_the_shared_catalogue() {
        assert_eq!(
            translate("Authentication failed", 0),
            "Échec de l’authentification"
        );
        assert_eq!(
            translate("Insufficient shares: need 3, got 2", 0),
            "Parts insuffisantes\u{a0}: 3 nécessaires, 2 obtenues"
        );
        // A core message nested inside another one is translated too.
        assert_eq!(
            translate("Possession proof rejected: Authentication failed", 0),
            "Preuve de possession rejetée\u{a0}: Échec de l’authentification"
        );
        assert_eq!(
            translate("Something only the UI says", 0),
            "Something only the UI says"
        );
    }
}
