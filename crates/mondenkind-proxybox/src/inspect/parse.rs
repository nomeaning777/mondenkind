//! What the inspectors read of a body, and how: typed in the places they look at, skipped
//! everywhere else. A long body is read once, from start to end, and nothing of it is kept but
//! what is judged: the text of messages and the data of images go by unread.

use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Zero or more `T`: where an API takes one, a list of them, or text. Text is skipped unread,
/// one `T` is a list of one, and `null` is none.
pub struct Many<T>(pub Vec<T>);

impl<T> Default for Many<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Many<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ManyVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ManyVisitor<T> {
            type Value = Many<T>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("text, an object or a list of them")
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(Many::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Many::default())
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Many::default())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut all = Vec::new();
                while let Some(one) = seq.next_element()? {
                    all.push(one);
                }
                Ok(Many(all))
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(|one| Many(vec![one]))
            }
        }

        deserializer.deserialize_any(ManyVisitor(PhantomData))
    }
}

/// Where a URL field leads, as far as a judgement goes: the content itself (`data:`), or
/// somewhere the service would fetch it from. The URL is not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Url {
    Data,
    Elsewhere,
}

/// A URL as the APIs give one: text, or an object with it as `url` (Chat Completions'
/// `image_url`). Absent, or `null`, as none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UrlField(pub Option<Url>);

impl UrlField {
    /// Whether it leads anywhere but to the content itself.
    pub fn fetched(&self) -> bool {
        self.0 == Some(Url::Elsewhere)
    }
}

fn classify(url: &str) -> Url {
    let scheme = url.trim_start().get(..5).unwrap_or_default();
    if scheme.eq_ignore_ascii_case("data:") {
        Url::Data
    } else {
        Url::Elsewhere
    }
}

impl<'de> Deserialize<'de> for UrlField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UrlVisitor;

        impl<'de> Visitor<'de> for UrlVisitor {
            type Value = UrlField;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a URL, or an object with one as url")
            }

            fn visit_str<E: de::Error>(self, url: &str) -> Result<Self::Value, E> {
                Ok(UrlField(Some(classify(url))))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UrlField(None))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UrlField(None))
            }

            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                d.deserialize_any(self)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut found = UrlField(None);
                let mut seen = false;
                while let Some(key) = map.next_key::<Key>()? {
                    if key.0 == "url" {
                        if seen {
                            return Err(de::Error::duplicate_field("url"));
                        }
                        seen = true;
                        found = map.next_value()?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(found)
            }
        }

        deserializer.deserialize_any(UrlVisitor)
    }
}

/// A part of a body read whole, as it is judged (a tool's definition, a container): every key
/// of every object in it once. JSON leaves an object whose key comes twice to each parser,
/// one of which takes the first value and another the last (RFC 8259 §4); ProxyBox would
/// judge one and the service act on the other, so such a body is not read.
#[derive(Clone, Debug, PartialEq)]
pub struct Strict(pub Value);

/// The error a key twice in one object is, told from others by its text.
pub const DUPLICATE_KEY: &str = "duplicate key";

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Strict;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Strict, E> {
                Ok(Strict(Value::Bool(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Strict, E> {
                Ok(Strict(Value::from(value)))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Strict, E> {
                Ok(Strict(Value::from(value)))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Strict, E> {
                Ok(Strict(Value::from(value)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Strict, E> {
                Ok(Strict(Value::String(value.to_owned())))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Strict, E> {
                Ok(Strict(Value::String(value)))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }

            fn visit_none<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }

            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Strict, D::Error> {
                Strict::deserialize(d)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut all = Vec::new();
                while let Some(Strict(one)) = seq.next_element()? {
                    all.push(one);
                }
                Ok(Strict(Value::Array(all)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut object = serde_json::Map::new();
                // The keys as the service reads them: escapes undone.
                while let Some(Key(key)) = map.next_key()? {
                    if object.contains_key(&key) {
                        return Err(de::Error::custom(DUPLICATE_KEY));
                    }
                    let Strict(value) = map.next_value()?;
                    object.insert(key, value);
                }
                Ok(Strict(Value::Object(object)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

/// An object's key, as text.
struct Key(String);

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Key)
    }
}

/// A name from a request (a tool's type, a model, a coding) as it may be written in records
/// and answers: as it is when it is a name as the APIs give them, 1 to 64 letters, digits,
/// `_`, `-` and `.`; `instead` otherwise, so that nothing else a request holds is written.
pub fn shown_name<'a>(name: &'a str, instead: &'a str) -> &'a str {
    let named = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if named { name } else { instead }
}

/// What a tool's type that is not shown is written as.
pub const UNSHOWN_TYPE: &str = "(a type ProxyBox does not show)";

/// The kinds of tools a body declares, each once: what the record says of it. Tools of the
/// user's own, which have no kind, are `function`/`custom` as their API calls them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolKinds(BTreeSet<String>);

/// How many kinds are kept for the record; a body with more is still judged whole.
const KINDS_KEPT: usize = 32;

impl ToolKinds {
    pub fn add(&mut self, kind: &str) {
        if self.0.len() < KINDS_KEPT {
            self.0.insert(shown_name(kind, UNSHOWN_TYPE).to_owned());
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for ToolKinds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for kind in &self.0 {
            if !first {
                f.write_str(",")?;
            }
            f.write_str(kind)?;
            first = false;
        }
        Ok(())
    }
}

/// The `type` of a tool's definition: absent and `null` as none.
pub fn kind_of(tool: &serde_json::Value) -> Option<&str> {
    tool.get("type").and_then(serde_json::Value::as_str)
}

/// Whether a definition's `type` is something other than text: a definition no API takes,
/// refused as one ProxyBox cannot read.
pub fn kind_is_odd(tool: &serde_json::Value) -> bool {
    tool.get("type")
        .is_some_and(|kind| !(kind.is_string() || kind.is_null()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Part {
        #[serde(default)]
        image_url: UrlField,
    }

    #[derive(Deserialize)]
    struct Holder {
        #[serde(default)]
        content: Many<Part>,
    }

    fn parts(json: &str) -> Vec<UrlField> {
        serde_json::from_str::<Holder>(json)
            .unwrap()
            .content
            .0
            .into_iter()
            .map(|part| part.image_url)
            .collect()
    }

    #[test]
    fn text_one_or_many_are_read_alike() {
        assert!(parts(r#"{"content":"just text"}"#).is_empty());
        assert!(parts(r#"{"content":null}"#).is_empty());
        assert!(parts(r#"{}"#).is_empty());
        assert_eq!(
            parts(r#"{"content":{"image_url":"https://example.com/a.png"}}"#),
            [UrlField(Some(Url::Elsewhere))]
        );
        assert_eq!(
            parts(
                r#"{"content":[{"image_url":"data:image/png;base64,AAAA"},{"image_url":{"url":" HTTP://x","detail":"low"}},{"text":"t"}]}"#
            ),
            [
                UrlField(Some(Url::Data)),
                UrlField(Some(Url::Elsewhere)),
                UrlField(None)
            ]
        );
        assert!(
            serde_json::from_str::<Holder>(
                r#"{"content":[{"image_url":{"url":"data:,","url":"https://x"}}]}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<Holder>(r#"{"content":[{"image_url":5}]}"#).is_err());
    }

    #[test]
    fn kinds_are_kept_once_and_in_order() {
        let mut kinds = ToolKinds::default();
        for kind in ["web_search", "function", "function", "custom"] {
            kinds.add(kind);
        }
        assert_eq!(kinds.to_string(), "custom,function,web_search");
        for n in 0..100 {
            kinds.add(&format!("k{n}"));
        }
        assert_eq!(kinds.0.len(), KINDS_KEPT);
    }

    #[test]
    fn names_are_shown_only_as_the_apis_give_them() {
        for name in ["web_search_20250305", "gpt-5.5", "a", &"x".repeat(64)] {
            assert_eq!(shown_name(name, "-"), name);
        }
        for name in [
            "",
            &"x".repeat(65),
            "has space",
            "line\nbreak",
            "ünïcode",
            "a,b",
            "sk-proj/secret:1",
        ] {
            assert_eq!(shown_name(name, "-"), "-", "{name}");
        }
        let mut kinds = ToolKinds::default();
        kinds.add("custom");
        kinds.add("my secret tool");
        assert_eq!(kinds.to_string(), format!("{UNSHOWN_TYPE},custom"));
    }

    #[test]
    fn strict_values_take_each_key_once() {
        let read = |json: &str| serde_json::from_str::<Strict>(json);
        assert_eq!(
            read(r#"{"a":[1,-2,3.5,"x",null,true,{"b":{}}]}"#)
                .unwrap()
                .0,
            serde_json::json!({"a":[1,-2,3.5,"x",null,true,{"b":{}}]})
        );
        for json in [
            r#"{"type":"custom","type":"web_fetch_20250910"}"#,
            r#"{"type":"custom","t\u0079pe":"web_fetch_20250910"}"#,
            r#"{"tools":[{"a":1,"b":2,"a":3}]}"#,
        ] {
            let error = read(json).unwrap_err();
            assert!(
                error.to_string().starts_with(DUPLICATE_KEY),
                "{json}: {error}"
            );
        }
    }
}
