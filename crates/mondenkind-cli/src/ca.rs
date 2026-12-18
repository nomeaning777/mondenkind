//! Trusting ProxyBox's CA in the environment: where the certificate is kept, and the
//! variables that point tools at it.
//!
//! Tools that read the system store need the CA added there, which takes root. Tools that
//! bring their own roots (Node, Python's requests, git with its own OpenSSL) need a variable.
//! Both are served: `install` writes the CA and a bundle of the system roots plus the CA
//! where the environment can read them, and `variables` names them in the variables the
//! common tools honour. A variable that *replaces* the roots gets the bundle, so that hosts
//! which are tunnelled rather than intercepted still verify. Java gets the same bundle as a
//! trust store of its own (`java-cacerts`), which Bazel is pointed at through its `bazelrc`.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The CA alone, for tools whose variable adds to their roots.
pub const CA_FILE: &str = "ca.crt";
/// The system roots plus the CA, for tools whose variable replaces their roots.
pub const BUNDLE_FILE: &str = "ca-bundle.crt";
/// The bundle as Java's trust store (JKS, password `changeit`).
pub const JAVA_FILE: &str = "java-cacerts";

/// Where the system keeps its roots as one PEM file, by distribution.
const SYSTEM_BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL, Fedora
    "/etc/ssl/ca-bundle.pem",             // SUSE
    "/etc/ssl/cert.pem",                  // macOS, OpenBSD
];

/// System certificate stores: where an extra CA goes, and what rebuilds the store.
const SYSTEM_STORES: [(&str, &str); 2] = [
    ("/usr/local/share/ca-certificates", "update-ca-certificates"), // Debian, Alpine
    ("/etc/pki/ca-trust/source/anchors", "update-ca-trust"),        // RHEL, Fedora
];

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("cannot write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "no system certificate store found (looked for {0}); install the ca-certificates package, or put it into the environment's image"
    )]
    NoSystemStore(String),
    #[error("{command} failed: {detail}")]
    SystemStore { command: String, detail: String },
}

/// The files `install` wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub ca: PathBuf,
    pub bundle: PathBuf,
    /// The bundle as Java's trust store.
    pub java: PathBuf,
    /// Whether the bundle has the system roots in it, or only the CA.
    pub with_system_roots: bool,
    /// Where the CA went in the system store, when asked.
    pub system: Option<PathBuf>,
    /// The NSS database the CA was added to, for Chromium, when `certutil` was available.
    pub nss: Option<PathBuf>,
}

/// The nickname the CA has in NSS databases.
const NSS_NICKNAME: &str = "mondenkind-proxybox";

/// Where this process keeps the CA: `/etc/mondenkind` for root, else the user's
/// configuration directory.
pub fn default_dir() -> PathBuf {
    if is_root() {
        return PathBuf::from("/etc/mondenkind");
    }
    user_dir()
}

fn user_dir() -> PathBuf {
    match std::env::var_os("XDG_CONFIG_HOME") {
        Some(config) if !config.is_empty() => PathBuf::from(config).join("mondenkind"),
        _ => {
            let home = std::env::var_os("HOME").unwrap_or_default();
            PathBuf::from(home).join(".config").join("mondenkind")
        }
    }
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// The CA files already installed, looked for in the user's directory and then the
/// system-wide one.
pub fn locate() -> Option<Installed> {
    [user_dir(), PathBuf::from("/etc/mondenkind")]
        .into_iter()
        .map(|dir| Installed {
            ca: dir.join(CA_FILE),
            bundle: dir.join(BUNDLE_FILE),
            java: dir.join(JAVA_FILE),
            with_system_roots: true,
            system: None,
            nss: None,
        })
        .find(|files| files.ca.is_file() && files.bundle.is_file())
}

/// The system's bundle of the certificates it trusts, where it has one.
pub fn system_bundle() -> Option<&'static Path> {
    SYSTEM_BUNDLES.iter().map(Path::new).find(|p| p.is_file())
}

/// Writes the CA and the bundle into `dir`, and into the system store when `system` is set.
pub fn install(pem: &str, dir: &Path, system: bool) -> Result<Installed, CaError> {
    let system = if system {
        Some(install_in_system_store(pem)?)
    } else {
        None
    };
    let mut installed = install_in(pem, dir, system_bundle())?;
    installed.system = system;
    installed.nss = install_in_nss(&installed.ca)?;
    Ok(installed)
}

/// Adds the CA to the user's NSS database, which Chromium reads, when `certutil` (package
/// libnss3-tools) is installed. Firefox keeps its own database per profile; see the docs.
fn install_in_nss(ca: &Path) -> Result<Option<PathBuf>, CaError> {
    if Command::new("certutil").arg("-H").output().is_err() {
        return Ok(None);
    }
    let home = std::env::var_os("HOME").unwrap_or_default();
    let db = PathBuf::from(home).join(".pki").join("nssdb");
    std::fs::create_dir_all(&db).map_err(|source| CaError::Write {
        path: db.clone(),
        source,
    })?;
    let sql = format!("sql:{}", db.display());
    if !db.join("cert9.db").is_file() {
        certutil(&["-N", "--empty-password", "-d", &sql])?;
    }
    // Replace what an earlier install left, which may be another CA under the same name.
    let _ = Command::new("certutil")
        .args(["-D", "-d", &sql, "-n", NSS_NICKNAME])
        .output();
    let ca = ca.display().to_string();
    certutil(&["-A", "-d", &sql, "-n", NSS_NICKNAME, "-t", "C,,", "-i", &ca])?;
    Ok(Some(db))
}

fn certutil(args: &[&str]) -> Result<(), CaError> {
    let output =
        Command::new("certutil")
            .args(args)
            .output()
            .map_err(|e| CaError::SystemStore {
                command: "certutil".to_owned(),
                detail: e.to_string(),
            })?;
    if !output.status.success() {
        return Err(CaError::SystemStore {
            command: format!("certutil {}", args.join(" ")),
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(())
}

/// Writes `ca.crt`, `ca-bundle.crt` and `java-cacerts` into `dir`; the bundle is `base` plus
/// the CA, or the CA alone when there is no base, and the trust store holds the same.
pub fn install_in(pem: &str, dir: &Path, base: Option<&Path>) -> Result<Installed, CaError> {
    let pem = pem.trim_end();
    std::fs::create_dir_all(dir).map_err(|source| CaError::Write {
        path: dir.to_owned(),
        source,
    })?;
    let ca = dir.join(CA_FILE);
    write(&ca, &format!("{pem}\n"))?;

    let mut bundle_text = String::new();
    if let Some(base) = base {
        bundle_text = std::fs::read_to_string(base).map_err(|source| CaError::Read {
            path: base.to_owned(),
            source,
        })?;
    }
    if !bundle_text.contains(pem) {
        if !bundle_text.is_empty() && !bundle_text.ends_with('\n') {
            bundle_text.push('\n');
        }
        bundle_text.push_str(pem);
        bundle_text.push('\n');
    }
    let bundle = dir.join(BUNDLE_FILE);
    write(&bundle, &bundle_text)?;
    let java = dir.join(JAVA_FILE);
    let own = crate::jks::certificates(pem).into_iter().next();
    let store = crate::jks::trust_store(
        &crate::jks::certificates(&bundle_text),
        own.as_deref().map(|der| (der, NSS_NICKNAME)),
    );
    std::fs::write(&java, store).map_err(|source| CaError::Write {
        path: java.clone(),
        source,
    })?;
    Ok(Installed {
        ca,
        bundle,
        java,
        with_system_roots: base.is_some(),
        system: None,
        nss: None,
    })
}

/// Puts the CA into the system store and rebuilds it. Takes root.
fn install_in_system_store(pem: &str) -> Result<PathBuf, CaError> {
    let (dir, command) = SYSTEM_STORES
        .iter()
        .find(|(dir, _)| Path::new(dir).is_dir())
        .ok_or_else(|| {
            CaError::NoSystemStore(
                SYSTEM_STORES
                    .iter()
                    .map(|(dir, _)| *dir)
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        })?;
    let path = Path::new(dir).join("mondenkind-proxybox.crt");
    write(&path, &format!("{}\n", pem.trim_end()))?;
    let output = Command::new(command)
        .output()
        .map_err(|e| CaError::SystemStore {
            command: command.to_string(),
            detail: e.to_string(),
        })?;
    if !output.status.success() {
        return Err(CaError::SystemStore {
            command: command.to_string(),
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(path)
}

fn write(path: &Path, text: &str) -> Result<(), CaError> {
    std::fs::write(path, text).map_err(|source| CaError::Write {
        path: path.to_owned(),
        source,
    })
}

/// Bazel's `bazelrc` for the trust store: Bazel runs on a JDK of its own, which reads neither
/// the system store nor a variable, and takes these startup options from its rc files. The
/// path is made absolute, since Bazel runs from anywhere, and quoted where its rc files would
/// split it (they split words as a shell does).
pub fn bazelrc(java: &Path) -> String {
    let java = std::path::absolute(java).unwrap_or_else(|_| java.to_owned());
    format!(
        "startup {}\n\
         startup --host_jvm_args=-Djavax.net.ssl.trustStorePassword={}\n",
        rc_word(&format!(
            "--host_jvm_args=-Djavax.net.ssl.trustStore={}",
            java.display()
        )),
        crate::jks::PASSWORD
    )
}

/// One word of a `bazelrc` line: as it is when nothing in it is special, else in single
/// quotes, a quote in it closed, escaped and opened again.
fn rc_word(word: &str) -> String {
    let plain = word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_=./:@%+,".contains(c));
    if plain {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// The `bazelrc` this process configures: the system's for root (`/etc/bazel.bazelrc`, read
/// by every user's Bazel), else the user's `~/.bazelrc`.
pub fn bazelrc_file() -> PathBuf {
    if is_root() {
        return PathBuf::from("/etc/bazel.bazelrc");
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".bazelrc")
}

/// The variables that make the common tools trust the CA: the bundle where the variable
/// replaces the tool's roots, the CA alone where it adds to them.
pub fn variables(installed: &Installed) -> Vec<(&'static str, String)> {
    let bundle = installed.bundle.display().to_string();
    let ca = installed.ca.display().to_string();
    vec![
        ("SSL_CERT_FILE", bundle.clone()), // OpenSSL, rustls, Go, Python ssl
        ("CURL_CA_BUNDLE", bundle.clone()), // curl
        ("REQUESTS_CA_BUNDLE", bundle.clone()), // Python requests
        ("GIT_SSL_CAINFO", bundle.clone()), // git
        ("CARGO_HTTP_CAINFO", bundle.clone()), // cargo
        ("PIP_CERT", bundle.clone()),      // pip, which ships its own roots
        ("HTTPLIB2_CA_CERTS", bundle.clone()), // httplib2, likewise (gsutil, Google API clients)
        ("CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE", bundle), // gcloud, likewise
        ("NODE_EXTRA_CA_CERTS", ca.clone()), // Node.js, Bun
        ("DENO_CERT", ca),                 // Deno
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mondenkind-cli-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_bundle_is_the_system_roots_plus_the_ca_once() {
        let dir = temp_dir("bundle");
        let base = dir.join("system.crt");
        std::fs::write(
            &base,
            "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----",
        )
        .unwrap();
        let target = dir.join("target");

        let installed = install_in(&format!("{PEM}\n"), &target, Some(&base)).unwrap();
        assert_eq!(installed.ca, target.join("ca.crt"));
        assert_eq!(installed.bundle, target.join("ca-bundle.crt"));
        assert!(installed.with_system_roots);
        assert_eq!(
            std::fs::read_to_string(&installed.ca).unwrap(),
            format!("{PEM}\n")
        );
        let bundle = std::fs::read_to_string(&installed.bundle).unwrap();
        assert_eq!(
            bundle,
            format!("-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----\n{PEM}\n")
        );

        // Java's trust store holds the same, the CA under its own name.
        assert_eq!(installed.java, target.join("java-cacerts"));
        let roots = crate::jks::certificates(&bundle);
        assert_eq!(roots.len(), 2);
        let store = std::fs::read(&installed.java).unwrap();
        assert_eq!(
            store,
            crate::jks::trust_store(&roots, Some((&roots[1], NSS_NICKNAME)))
        );
        assert!(store.starts_with(&[0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2, 0, 0, 0, 2]));

        // Installing again, with the bundle itself as the base, adds nothing.
        let again = install_in(PEM, &target, Some(&installed.bundle)).unwrap();
        assert_eq!(std::fs::read_to_string(again.bundle).unwrap(), bundle);
        assert_eq!(std::fs::read(&again.java).unwrap(), store);

        // Without system roots the bundle is the CA alone, and says so.
        let alone = install_in(PEM, &dir.join("alone"), None).unwrap();
        assert!(!alone.with_system_roots);
        assert_eq!(
            std::fs::read_to_string(alone.bundle).unwrap(),
            format!("{PEM}\n")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn variables_point_replacing_tools_at_the_bundle_and_adding_tools_at_the_ca() {
        let installed = Installed {
            ca: PathBuf::from("/etc/mondenkind/ca.crt"),
            bundle: PathBuf::from("/etc/mondenkind/ca-bundle.crt"),
            java: PathBuf::from("/etc/mondenkind/java-cacerts"),
            with_system_roots: true,
            system: None,
            nss: None,
        };
        let variables = variables(&installed);
        let get = |name: &str| {
            variables
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.as_str())
                .unwrap()
        };
        assert_eq!(get("SSL_CERT_FILE"), "/etc/mondenkind/ca-bundle.crt");
        assert_eq!(get("GIT_SSL_CAINFO"), "/etc/mondenkind/ca-bundle.crt");
        assert_eq!(get("NODE_EXTRA_CA_CERTS"), "/etc/mondenkind/ca.crt");
        assert_eq!(get("PIP_CERT"), "/etc/mondenkind/ca-bundle.crt");
        assert_eq!(get("HTTPLIB2_CA_CERTS"), "/etc/mondenkind/ca-bundle.crt");
        assert_eq!(
            get("CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"),
            "/etc/mondenkind/ca-bundle.crt"
        );
        assert_eq!(variables.len(), 10);
    }

    #[test]
    fn bazel_is_pointed_at_the_trust_store_by_startup_options() {
        assert_eq!(
            bazelrc(Path::new("/etc/mondenkind/java-cacerts")),
            "startup --host_jvm_args=-Djavax.net.ssl.trustStore=/etc/mondenkind/java-cacerts\n\
             startup --host_jvm_args=-Djavax.net.ssl.trustStorePassword=changeit\n"
        );
        // A path Bazel would split is quoted, a quote in it too.
        assert_eq!(
            bazelrc(Path::new("/tmp/ca files/it's/java-cacerts"))
                .lines()
                .next(),
            Some(
                r"startup '--host_jvm_args=-Djavax.net.ssl.trustStore=/tmp/ca files/it'\''s/java-cacerts'"
            )
        );
        // A relative one is made absolute: Bazel runs from anywhere.
        let relative = bazelrc(Path::new("certs/java-cacerts"));
        let cwd = std::env::current_dir().unwrap();
        assert!(
            relative.contains(&format!(
                "trustStore={}",
                cwd.join("certs/java-cacerts").display()
            )),
            "{relative}"
        );
    }

    #[test]
    fn the_user_directory_follows_xdg_then_home() {
        // Only the shape is checked; the environment of the test runner is not touched.
        let dir = user_dir();
        assert!(dir.ends_with("mondenkind"), "{}", dir.display());
    }
}
