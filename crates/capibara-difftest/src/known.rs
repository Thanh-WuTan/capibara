//! The list of explained disagreements.

use serde::Deserialize;

use crate::Report;

/// One explanation, which covers one or more classes of disagreements.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownDifference {
    /// Patterns for class keys, such as `64:sleigh_rejects:vprotd@xop`. A
    /// `*` matches any text, so `*@dup_prefix` matches every class with
    /// that tag in both modes.
    pub classes: Vec<String>,
    /// Why the decoders disagree, and which one is right.
    pub reason: String,
}

impl KnownDifference {
    fn matches(&self, key: &str) -> bool {
        self.classes.iter().any(|pattern| glob(pattern, key))
    }
}

/// The contents of `known-differences.toml`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownDifferences {
    /// The explained classes.
    #[serde(default, rename = "difference")]
    pub differences: Vec<KnownDifference>,
}

impl KnownDifferences {
    /// The list that ships with Capibara.
    pub fn builtin() -> KnownDifferences {
        KnownDifferences::parse(include_str!("../known-differences.toml"))
            .expect("known-differences.toml is valid")
    }

    /// Parses a list in TOML.
    pub fn parse(text: &str) -> Result<KnownDifferences, toml::de::Error> {
        toml::from_str(text)
    }

    /// Returns the explanation for a class key, if there is one.
    pub fn explain(&self, key: &str) -> Option<&KnownDifference> {
        self.differences.iter().find(|known| known.matches(key))
    }

    /// Returns the class keys in a report that have no explanation.
    pub fn unexplained<'a>(&self, report: &'a Report) -> Vec<&'a str> {
        report
            .classes
            .keys()
            .filter(|key| self.explain(key).is_none())
            .map(String::as_str)
            .collect()
    }
}

/// Matches `text` against `pattern`, in which `*` matches any text.
fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !text.starts_with(first) || !text[first.len()..].ends_with(last) {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(index) => rest = &rest[index + part.len()..],
            None => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_keys_and_prefixes() {
        let known = KnownDifferences::parse(
            r#"
            [[difference]]
            classes = ["length:nop"]
            reason = "a"

            [[difference]]
            classes = ["sleigh_rejects:v*", "operands:x"]
            reason = "b"
            "#,
        )
        .unwrap();
        assert_eq!(known.explain("length:nop").unwrap().reason, "a");
        assert!(known.explain("length:nopw").is_none());
        assert_eq!(
            known.explain("sleigh_rejects:vpdpbusd").unwrap().reason,
            "b"
        );
        assert!(known.explain("sleigh_rejects:aesenc").is_none());
        assert_eq!(known.explain("operands:x").unwrap().reason, "b");
    }

    #[test]
    fn globs_match_anywhere() {
        assert!(glob("*@dup_prefix", "operands:les@dup_prefix"));
        assert!(!glob("*@dup_prefix", "operands:les@dup_prefixes"));
        assert!(glob("mnemonic:prefetch*/nop", "mnemonic:prefetcht0/nop"));
        assert!(!glob("mnemonic:prefetch*/nop", "mnemonic:prefetcht0/nopw"));
        assert!(glob("a*b*c", "aXbYc"));
        assert!(!glob("a*b*c", "aXcYb"));
        assert!(!glob("ab*b", "ab"));
        assert!(glob("ab*b", "abb"));
    }

    #[test]
    fn builtin_list_parses_and_has_reasons() {
        let known = KnownDifferences::builtin();
        assert!(!known.differences.is_empty());
        for difference in &known.differences {
            assert!(!difference.classes.is_empty());
            assert!(
                !difference.reason.trim().is_empty(),
                "{:?}",
                difference.classes
            );
        }
    }
}
