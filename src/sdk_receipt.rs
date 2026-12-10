// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// Retain everything read by the Clang and full-LTO validators, not the SDK's
/// large build-provenance inventory. This is projection, not validation: keep
/// selected values' types and last-key-wins behavior for the existing checks.
pub(super) fn parse(bytes: &[u8]) -> serde_json::Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let receipt = Projection::Receipt.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(receipt)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Projection {
    Receipt,
    Identity,
    Discard,
}

impl Projection {
    fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Receipt => &["complete", "identity", "regressions", "lto", "outputs"],
            Self::Identity => &[
                "schema",
                "version",
                "patch_sha256",
                "clang_patch_sha256",
                "mode",
            ],
            Self::Discard => &[],
        }
    }
}

impl<'de> DeserializeSeed<'de> for Projection {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        // Consume even irrelevant values through the normal JSON value parser:
        // UTF-8, numeric range, nesting and syntax checks must still apply.
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Projection {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Value, A::Error> {
        let fields = self.fields();
        let mut retained = Map::new();
        while let Some(index) = object.next_key_seed(FieldIndex(fields))? {
            if let Some(index) = index {
                let name = fields[index];
                let value = if self == Self::Receipt && name == "identity" {
                    object.next_value_seed(Self::Identity)?
                } else {
                    object.next_value::<Value>()?
                };
                retained.insert(name.to_owned(), value);
            } else {
                object.next_value_seed(Self::Discard)?;
            }
        }
        Ok(if self == Self::Discard {
            Value::Null
        } else {
            Value::Object(retained)
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut array: A) -> Result<Value, A::Error> {
        while array.next_element_seed(Self::Discard)?.is_some() {}
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E>(self, _: &str) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}

struct FieldIndex(&'static [&'static str]);

impl<'de> DeserializeSeed<'de> for FieldIndex {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_identifier(self)
    }
}

impl<'de> Visitor<'de> for FieldIndex {
    type Value = Option<usize>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON object field name")
    }

    fn visit_str<E>(self, name: &str) -> Result<Self::Value, E> {
        Ok(self.0.iter().position(|candidate| *candidate == name))
    }
}

#[cfg(test)]
mod tests {
    use super::parse;
    use serde_json::{json, Value};

    #[test]
    fn retains_validator_inputs_without_build_inventory() {
        let expected = json!({
            "complete": true,
            "identity": {"schema": 4, "version": "23.1.6", "patch_sha256": "codegen",
                         "clang_patch_sha256": "driver", "mode": "targeted"},
            "regressions": ["static_alloca", "nonstatic_control", "clang_driver_outputs"],
            "lto": {"schema": 1, "llvm_linkage": "static", "codegen_archive": "lib/LLVMCodeGen.lib",
                    "codegen_sha256": "archive", "linker": "bin/lld.exe", "linker_sha256": "linker",
                    "regressions": ["full_lto_native"], "flavors": {"coff": "bin/lld-link.exe"}},
            "outputs": {"lib/LLVMCodeGen.lib": "archive", "bin/lld.exe": "linker",
                        "bin/lld-link.exe": "linker"}
        });
        let mut input = expected.clone();
        input["identity"]["base_sdk"] = json!({"files": ["include/a.h", "C:\\sdk\\b.h", "λ😀"],
                                              "numbers": [0, -1, 0.25, 18446744073709551616.0]});
        input["build_logs"] = json!([{"success": true}, null, [1, 2, 3]]);
        assert_eq!(
            parse(&serde_json::to_vec(&input).unwrap()).unwrap(),
            expected
        );
    }

    #[test]
    fn duplicate_and_escaped_keys_keep_the_last_value() {
        let input = br#"{
            "complete": false, "co\u006dplete": true,
            "identity": {"schema": 1},
            "iden\u0074ity": {"schema": 2, "schema": 4, "version": "old", "version": "23.1.6"},
            "regressions": [], "regressions": ["clang_driver_outputs"],
            "lto": false, "lto": {"linker": "bin/lld"},
            "outputs": {"bin/lld": "old", "bin/lld": "new"}
        }"#;
        assert_eq!(
            parse(input).unwrap(),
            serde_json::from_slice::<Value>(input).unwrap()
        );
    }

    #[test]
    fn malformed_ignored_metadata_is_still_rejected() {
        let malformed: &[&[u8]] = &[
            b"{\"unused\":\"\xff\"}",
            br#"{"identity":{"unused":"\uD800"}}"#,
            br#"{"unused":1e400}"#,
            br#"{"unused":1e400,"unused":0}"#,
            br#"{"unused":[0,]}"#,
            br#"{"unused":{"x":true,}}"#,
            b"{\"unused\":\"\x01\"}",
            b"{} true",
            b"",
        ];
        for input in malformed {
            assert!(serde_json::from_slice::<Value>(input).is_err());
            assert!(parse(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn nesting_limits_match_the_full_value_parser() {
        for depth in [0, 1, 64, 125, 126, 127, 128, 129, 256] {
            let input = format!("{{\"unused\":{}0{}}}", "[".repeat(depth), "]".repeat(depth));
            assert_eq!(
                parse(input.as_bytes()).is_ok(),
                serde_json::from_slice::<Value>(input.as_bytes()).is_ok(),
                "depth {depth}"
            );
        }
    }

    #[test]
    fn wrong_selected_types_remain_invalid_for_the_same_checks() {
        for value in [
            json!(null),
            json!(true),
            json!(17),
            json!("text"),
            json!([1, 2]),
        ] {
            let bytes = serde_json::to_vec(&value).unwrap();
            let projected = parse(&bytes).unwrap();
            assert_eq!(projected["complete"], value["complete"]);
            assert_eq!(projected["identity"]["schema"], value["identity"]["schema"]);
            let input = json!({"identity":value, "complete":value, "regressions":value,
                               "lto":value, "outputs":value});
            let projected = parse(&serde_json::to_vec(&input).unwrap()).unwrap();
            assert_eq!(projected["identity"]["schema"], input["identity"]["schema"]);
            for field in ["complete", "regressions", "lto", "outputs"] {
                assert_eq!(projected[field], input[field]);
            }
        }
    }
}
