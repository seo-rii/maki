//! The oracle the JSON targets (`http_response`, `websocket_response`)
//! share: which documents serde_json's `Value`, their reference, reads
//! otherwise than as JSON. A target compares the provider's selective
//! parser with `Value` on every other document.

/// Whether serde_json's `Value` reads some object of `json` as something
/// else. With the `raw_value` feature, which the witness enables and
/// feature unification spreads, `Value` reads an object whose first key,
/// decoded, is serde_json's private raw-value token as the JSON text of
/// that key's string value. The walk decodes keys as `Value` does (an
/// escaped token is the token) and stops where the document stops parsing,
/// which is where `Value` stops before it meets one.
pub(crate) fn reads_raw_value(json: &[u8]) -> bool {
    use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use std::cell::Cell;

    const TOKEN: &str = "$serde_json::private::RawValue";

    struct Walk<'a>(&'a Cell<bool>);

    impl<'de> DeserializeSeed<'de> for Walk<'_> {
        type Value = ();

        fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Walk<'_> {
        type Value = ();

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON value")
        }

        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }

        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }

        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }

        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }

        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
            while sequence.next_element_seed(Walk(self.0))?.is_some() {}
            Ok(())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut first = true;
            while let Some(key) = map.next_key::<String>()? {
                if first && key == TOKEN {
                    self.0.set(true);
                }
                first = false;
                map.next_value_seed(Walk(self.0))?;
            }
            Ok(())
        }
    }

    let found = Cell::new(false);
    let _ = Walk(&found).deserialize(&mut serde_json::Deserializer::from_slice(json));
    found.get()
}

#[cfg(test)]
mod tests {
    use super::reads_raw_value;

    /// The oracle skips exactly the documents serde_json's `Value` reads
    /// otherwise: an object whose first key decodes to the raw-value token,
    /// at any depth. Every other document is compared, so a classifier that
    /// skipped everything would leave the target without its oracle.
    #[test]
    fn only_a_first_key_that_decodes_to_the_token_skips_the_reference() {
        for flagged in [
            r#"{"$serde_json::private::RawValue":"1"}"#,
            r#"{"\u0024serde_json::private::RawValue":"1"}"#,
            r#"{"$s\u0065rde_json::private::RawValue":"1"}"#,
            r#"{"$serde_json\u003a:private::RawValue":"1"}"#,
            r#"{"id":5,"trace":{"$serde_json::private::RawValue":"[1]"}}"#,
            r#"[1,{"$serde_json::private::RawValue":"{}"}]"#,
        ] {
            assert!(reads_raw_value(flagged.as_bytes()), "{flagged}");
        }
        for compared in [
            r#"{"id":1,"$serde_json::private::RawValue":"1"}"#,
            r#"{"id":1,"note":"$serde_json::private::RawValue"}"#,
            r#"{"$serde_json::private::RawValueX":"1"}"#,
            r#"["$serde_json::private::RawValue"]"#,
            r#"{"id":5,"items":[{"unit":20,"data":"YQ=="}],"error":null}"#,
            "",
            "[",
        ] {
            assert!(!reads_raw_value(compared.as_bytes()), "{compared}");
        }
        // The token as a second key is a member like any other, also with
        // the `raw_value` feature, which the witness turns on here.
        let second: serde_json::Value =
            serde_json::from_str(r#"{"id":1,"$serde_json::private::RawValue":"1"}"#).unwrap();
        assert_eq!(second["$serde_json::private::RawValue"], "1");
    }
}
