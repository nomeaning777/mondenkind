//! Java's trust store, written without keytool (Bazel's embedded JDK has none on the PATH):
//! the JKS format, which every JDK reads (as `PKCS12`, its default type since Java 9, by the
//! compatibility that loads JKS too). Only trusted certificates, which a trust store is.
//!
//! The format: magic `FEEDFEED`, version 2, the number of entries, then per entry tag 2
//! (a trusted certificate), the alias, a time, the certificate type and its DER bytes; last,
//! a SHA-1 over the password as UTF-16BE, the words "Mighty Aphrodite", and everything
//! before it.

use base64::Engine;

/// The password Java's own `cacerts` has, which tools assume.
pub const PASSWORD: &str = "changeit";

/// The certificates in a PEM text, as DER, in order; anything else is skipped.
pub fn certificates(pem: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut found = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else {
            break;
        };
        let base64: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(base64) {
            found.push(der);
        }
        rest = &after[end + END.len()..];
    }
    found
}

/// A JKS trust store of `certificates` (DER), each once; `named` gets the alias `name`, the
/// others `root-N`. The times are zero, so that the same certificates make the same file.
pub fn trust_store(certificates: &[Vec<u8>], named: Option<(&[u8], &str)>) -> Vec<u8> {
    let mut unique: Vec<&Vec<u8>> = Vec::new();
    for certificate in certificates {
        if !unique.contains(&certificate) {
            unique.push(certificate);
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0xFEED_FEEDu32.to_be_bytes());
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(&(unique.len() as u32).to_be_bytes());
    let mut number = 0;
    for certificate in unique {
        let alias = match named {
            Some((der, name)) if der == certificate.as_slice() => name.to_owned(),
            _ => {
                number += 1;
                format!("root-{number:03}")
            }
        };
        out.extend_from_slice(&2u32.to_be_bytes());
        utf(&mut out, &alias);
        out.extend_from_slice(&0u64.to_be_bytes());
        utf(&mut out, "X.509");
        out.extend_from_slice(&(certificate.len() as u32).to_be_bytes());
        out.extend_from_slice(certificate);
    }
    let digest = {
        use sha1::Digest;
        let mut hasher = sha1::Sha1::new();
        for unit in PASSWORD.encode_utf16() {
            hasher.update(unit.to_be_bytes());
        }
        hasher.update(b"Mighty Aphrodite");
        hasher.update(&out);
        hasher.finalize()
    };
    out.extend_from_slice(&digest);
    out
}

/// Java's `writeUTF`, for the ASCII the aliases and the type are.
fn utf(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificates_are_read_from_pem_and_stored_once_each() {
        let pem = "junk\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n\
                   -----BEGIN PRIVATE KEY-----\nBAUG\n-----END PRIVATE KEY-----\n\
                   -----BEGIN CERTIFICATE-----\nBAUG\nBw==\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let found = certificates(pem);
        assert_eq!(found, vec![vec![1, 2, 3], vec![4, 5, 6, 7], vec![1, 2, 3]]);
        let store = trust_store(&found, Some((&[4, 5, 6, 7], "mondenkind-proxybox")));
        let mut expected = vec![0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2, 0, 0, 0, 2];
        for (alias, der) in [
            ("root-001", &[1u8, 2, 3][..]),
            ("mondenkind-proxybox", &[4, 5, 6, 7]),
        ] {
            expected.extend_from_slice(&[0, 0, 0, 2]);
            expected.extend_from_slice(&(alias.len() as u16).to_be_bytes());
            expected.extend_from_slice(alias.as_bytes());
            expected.extend_from_slice(&[0; 8]);
            expected.extend_from_slice(b"\0\x05X.509");
            expected.extend_from_slice(&(der.len() as u32).to_be_bytes());
            expected.extend_from_slice(der);
        }
        assert_eq!(&store[..store.len() - 20], expected.as_slice());
        // The same certificates, the same file.
        assert_eq!(
            store,
            trust_store(&found, Some((&[4, 5, 6, 7], "mondenkind-proxybox")))
        );
    }
}
