//! A key a user logs in with, as Warpgate keeps one.

use serde::Deserialize;

/// What Warpgate knows one key of a user's by.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, derive_more::Display,
)]
#[serde(transparent)]
pub struct KeyId(uuid::Uuid);

/// A public key Warpgate lets a user log in with.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PublicKey {
    pub id: KeyId,
    /// What whoever gave the key called it.
    pub label: String,
    /// The key as OpenSSH writes one, without a comment: `ssh-ed25519 AAAA...`.
    #[serde(rename = "openssh_public_key")]
    pub line: String,
}

impl PublicKey {
    /// Whether this is the key `line` says: a public key as OpenSSH writes one, with a
    /// comment or without. Warpgate keeps no comment, so the kind and the key itself are
    /// what is compared.
    pub fn is(&self, line: &str) -> bool {
        let key = |line: &str| -> Option<(String, String)> {
            let mut words = line.split_whitespace();
            Some((words.next()?.to_owned(), words.next()?.to_owned()))
        };
        key(&self.line).is_some_and(|kept| Some(kept) == key(line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDrvxRT9PMYBzOeMMBnZq20029qCDgYdqBs26GXOKHHX";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMF5Upqwvkir+/dbEmqd9/CKHdb0bupqnD5M/Xl0HIWI";

    #[test]
    fn a_key_is_read_as_warpgate_sends_it_and_known_again_whatever_its_comment() {
        // As Warpgate 0.30.4 answers when a key is given.
        let kept: PublicKey = serde_json::from_str(&format!(
            r#"{{
                "date_added": "2026-11-18T03:28:50.680837413Z",
                "id": "eb3c0124-f20c-44f4-9c6b-4196ab6f0fe6",
                "label": "mondenkind",
                "last_used": null,
                "openssh_public_key": "{KEY}"
            }}"#
        ))
        .unwrap();
        assert_eq!(kept.id.to_string(), "eb3c0124-f20c-44f4-9c6b-4196ab6f0fe6");
        assert_eq!(kept.label, "mondenkind");
        assert_eq!(kept.line, KEY);

        assert!(kept.is(KEY));
        assert!(kept.is(&format!("{KEY} user:alice/warpgate")));
        assert!(kept.is(&format!("  {KEY}\n")));
        assert!(!kept.is(OTHER));
        assert!(!kept.is(&KEY.replace("ssh-ed25519", "ssh-rsa")));
        // What is no key is no key's equal, an empty line kept at Warpgate included.
        for line in ["", "ssh-ed25519", "   "] {
            assert!(!kept.is(line), "{line:?}");
            let odd = PublicKey {
                line: line.to_owned(),
                ..kept.clone()
            };
            assert!(!odd.is(line) && !odd.is(KEY), "{line:?}");
        }
    }
}
