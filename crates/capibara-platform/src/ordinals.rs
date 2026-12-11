//! Names of functions imported by ordinal.

use std::collections::HashMap;
use std::sync::OnceLock;

const ORDINALS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/platform/ordinals.txt"
));

/// Libraries that export the same functions under the same ordinals as
/// another library in the table.
const ALIASES: &[(&str, &str)] = &[("wsock32.dll", "ws2_32.dll")];

/// Returns the name of the function that `library` exports under
/// `ordinal`, if Capibara knows it. Library names are compared without
/// regard to case.
pub fn ordinal_name(library: &str, ordinal: u16) -> Option<&'static str> {
    static TABLE: OnceLock<HashMap<(String, u16), &'static str>> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        ORDINALS
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let mut fields = line.split_whitespace();
                let (Some(library), Some(ordinal), Some(name), None) =
                    (fields.next(), fields.next(), fields.next(), fields.next())
                else {
                    panic!("malformed ordinal line: {line}");
                };
                let ordinal = ordinal.parse().expect("ordinal number");
                ((library.to_lowercase(), ordinal), name)
            })
            .collect()
    });
    let library = library.to_lowercase();
    let library = ALIASES
        .iter()
        .find(|(alias, _)| *alias == library)
        .map_or(library.as_str(), |(_, target)| target);
    table.get(&(library.to_string(), ordinal)).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_winsock_ordinals() {
        assert_eq!(ordinal_name("ws2_32.dll", 23), Some("socket"));
        assert_eq!(ordinal_name("WS2_32.DLL", 115), Some("WSAStartup"));
        assert_eq!(ordinal_name("wsock32.dll", 4), Some("connect"));
        assert_eq!(ordinal_name("ws2_32.dll", 9999), None);
        assert_eq!(ordinal_name("kernel32.dll", 1), None);
    }

    #[test]
    fn the_table_has_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for line in ORDINALS
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        {
            let key: Vec<&str> = line.split_whitespace().take(2).collect();
            assert!(seen.insert(key.clone()), "duplicate {key:?}");
        }
    }
}
