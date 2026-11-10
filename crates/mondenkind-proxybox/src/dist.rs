//! The CLI ProxyBox hands to environments, so that one installs it from the gateway it is
//! behind and gets the build matching the ProxyBox it talks to. The binaries live in
//! `[api] dist_dir` as `<os>-<arch>/mondenkind`, put there by the image build.

use std::path::{Path, PathBuf};

use axum::Json;
use axum::extract::{Path as UrlPath, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use mondenkind_api as api;

use crate::api::{ApiError, ApiState};

/// The file name of the CLI within each target's directory.
const BINARY: &str = "mondenkind";

/// The builds under `dist_dir`, as `<os>/<arch>`, in name order.
pub fn targets(dist_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dist_dir) else {
        return Vec::new();
    };
    let mut targets: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.path().join(BINARY).is_file())
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            let (os, arch) = name.split_once('-')?;
            Some(format!("{os}/{arch}"))
        })
        .collect();
    targets.sort();
    targets
}

/// The SHA-256 (hex) of each build under `dist_dir`, by `<os>/<arch>`; a build that cannot be
/// read is left out.
pub fn digests(dist_dir: &Path) -> std::collections::BTreeMap<String, String> {
    targets(dist_dir)
        .into_iter()
        .filter_map(|target| {
            let (os, arch) = target.split_once('/')?;
            let bytes = std::fs::read(binary_path(dist_dir, os, arch)?).ok()?;
            let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
            let hex = digest
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            Some((target, hex))
        })
        .collect()
}

/// A plain lower-case token, as `uname -s` and `uname -m` produce; nothing a path could be
/// built from.
fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Where the build for `os`/`arch` would be, if the names are tokens at all.
pub fn binary_path(dist_dir: &Path, os: &str, arch: &str) -> Option<PathBuf> {
    (token(os) && token(arch)).then(|| dist_dir.join(format!("{os}-{arch}")).join(BINARY))
}

/// `GET /v1/cli`: the version and the builds at hand.
pub async fn list(State(ApiState { dist_dir, .. }): State<ApiState>) -> Json<api::CliDistribution> {
    Json(api::CliDistribution {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        targets: targets(&dist_dir),
    })
}

/// `GET /v1/cli/{os}/{arch}`: the binary.
pub async fn binary(
    State(ApiState { dist_dir, .. }): State<ApiState>,
    UrlPath((os, arch)): UrlPath<(String, String)>,
) -> Response {
    let unknown = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::UnknownTarget,
            format!("no CLI for {os}/{arch}; GET /v1/cli lists the builds at hand"),
        )
        .into_response()
    };
    let Some(path) = binary_path(&dist_dir, &os, &arch) else {
        return unknown();
    };
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{BINARY}\""),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => unknown(),
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "the CLI binary could not be read");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                api::ErrorCode::Internal,
                "the CLI binary could not be read",
            )
            .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dist() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mondenkind-dist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("linux-x86_64")).unwrap();
        std::fs::write(dir.join("linux-x86_64").join(BINARY), b"\x7fELF fake").unwrap();
        std::fs::create_dir_all(dir.join("linux-aarch64")).unwrap(); // no binary in it
        std::fs::create_dir_all(dir.join("junk")).unwrap();
        dir
    }

    #[test]
    fn each_build_has_its_digest() {
        let dir = dist();
        let digests = digests(&dir);
        assert_eq!(digests.keys().collect::<Vec<_>>(), ["linux/x86_64"]);
        // What `printf '\177ELF fake' | sha256sum` says.
        let expected = "05067a1051ea4cc87d8f81a8f7144608987d36d97fb47ce6a6fc3a3568b0ccf3";
        assert_eq!(digests["linux/x86_64"], expected);
        assert_eq!(expected.len(), 64);
        assert!(super::digests(Path::new("/nonexistent")).is_empty());
    }

    #[test]
    fn the_builds_are_the_directories_that_hold_a_binary() {
        let dir = dist();
        assert_eq!(targets(&dir), ["linux/x86_64"]);
        assert!(targets(Path::new("/nonexistent")).is_empty());
        assert_eq!(
            binary_path(&dir, "linux", "x86_64"),
            Some(dir.join("linux-x86_64").join(BINARY))
        );
        for (os, arch) in [
            ("..", "x86_64"),
            ("linux", "x86_64/.."),
            ("Linux", "x86_64"),
            ("", "x"),
        ] {
            assert_eq!(binary_path(&dir, os, arch), None, "{os}/{arch}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
