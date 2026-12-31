//! What the inspectors read of a body, and how: typed in the places they look at, skipped
//! everywhere else. A long body is read once, from start to end, and nothing of it is kept but
//! what is judged: the text of messages and the data of images go by unread.

use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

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

/// An object's key, as text.
struct Key(String);

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Key)
    }
}

/// The kinds of tools a body declares, each once: what the record says of it. Tools of the
/// user's own, which have no kind, are `function`/`custom` as their API calls them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolKinds(BTreeSet<String>);

/// How many kinds are kept for the record; a body with more is still judged whole.
const KINDS_KEPT: usize = 32;

impl ToolKinds {
    pub fn add(&mut self, kind: &str) {
        if self.0.len() < KINDS_KEPT {
            // A kind is short, as the APIs name them; what is not is cut for the record.
            let kind: String = kind.chars().take(64).collect();
            self.0.insert(kind);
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
}
