//! YAML parsing with one fixed set of rules, so a setting never changes meaning silently.

use serde::de::DeserializeOwned;

/// Only `true` and `false` are booleans, and `no`, `010` and `1_000` stay text. Errors leave out
/// the source line, because it could hold a secret.
pub fn from_str<T: DeserializeOwned>(raw: &str) -> Result<T, serde_saphyr::Error> {
    let options = serde_saphyr::options! {
        strict_booleans: true,
        allow_numeric_underscores: false,
        leading_zero_numbers_as_strings: true,
        null_as_string: true,
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
        merge_keys: serde_saphyr::MergeKeyPolicy::AsOrdinary,
        with_snippet: false,
    };
    serde_saphyr::from_str_with_options(raw, options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn values_keep_their_meaning() {
        for (raw, want) in [
            ("no", json!("no")),
            ("on", json!("on")),
            ("010", json!("010")),
            ("1_000", json!("1_000")),
            ("true", json!(true)),
            ("5", json!(5)),
            ("null", json!(null)),
        ] {
            let got: Value = from_str(&format!("x: {raw}")).unwrap();
            assert_eq!(got["x"], want, "{raw}");
        }
        assert!(from_str::<bool>("yes").is_err());
        assert!(from_str::<u64>("1_000").is_err());
        assert_eq!(from_str::<Vec<String>>("").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn errors_do_not_quote_the_file() {
        let err = from_str::<Vec<bool>>("- true\n- hunter2\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "{err}");
        assert!(!err.to_string().contains("hunter2"), "{err}");
    }
}
