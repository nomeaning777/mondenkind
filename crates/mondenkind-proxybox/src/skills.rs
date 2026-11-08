//! The skills ProxyBox hands out: directories in the Agent Skills format, embedded at build
//! time from `skills/<name>/` at the repository's root and served over the environment API,
//! so that an environment installs them from the gateway it is behind (`mondenkind skill
//! install`) and gets the ones matching the ProxyBox it talks to.

use axum::Json;
use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use mondenkind_api as api;

use crate::api::ApiError;

/// One embedded skill: a directory of files.
pub struct Skill {
    pub name: &'static str,
    /// (path within the skill's directory, contents); `SKILL.md` first.
    pub files: &'static [(&'static str, &'static str)],
}

/// Every skill this build carries.
pub const SKILLS: &[Skill] = &[Skill {
    name: "mondenkind",
    files: &[(
        "SKILL.md",
        include_str!("../../../skills/mondenkind/SKILL.md"),
    )],
}];

impl Skill {
    pub fn find(name: &str) -> Option<&'static Skill> {
        SKILLS.iter().find(|skill| skill.name == name)
    }

    pub fn file(&self, path: &str) -> Option<&'static str> {
        self.files
            .iter()
            .find(|(file, _)| *file == path)
            .map(|(_, contents)| *contents)
    }

    /// What the front matter of `SKILL.md` says the skill is for.
    pub fn description(&self) -> String {
        description_of(self.file("SKILL.md").unwrap_or_default())
    }

    pub fn describe(&self) -> api::Skill {
        api::Skill {
            name: self.name.to_owned(),
            description: self.description(),
            files: self
                .files
                .iter()
                .map(|(file, _)| (*file).to_owned())
                .collect(),
        }
    }
}

/// The `description:` line of a `SKILL.md` front matter (between the first two `---` lines).
fn description_of(skill_md: &str) -> String {
    let mut lines = skill_md.lines();
    if lines.next().map(str::trim) != Some("---") {
        return String::new();
    }
    for line in lines {
        if line.trim() == "---" {
            break;
        }
        if let Some(rest) = line.strip_prefix("description:") {
            return rest.trim().trim_matches('"').to_owned();
        }
    }
    String::new()
}

/// `GET /v1/skills`: every skill, with its description and files.
pub async fn list() -> Json<Vec<api::Skill>> {
    Json(SKILLS.iter().map(Skill::describe).collect())
}

/// `GET /v1/skills/{name}/{path}`: one file of a skill, as text.
pub async fn file(Path((name, path)): Path<(String, String)>) -> Response {
    let Some(contents) = Skill::find(&name).and_then(|skill| skill.file(&path)) else {
        return ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::UnknownSkill,
            format!("no skill {name} with a file {path}"),
        )
        .into_response();
    };
    let content_type = if path.ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, content_type)],
        contents,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::get;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn every_skill_starts_with_skill_md_and_describes_itself() {
        for skill in SKILLS {
            assert_eq!(skill.files[0].0, "SKILL.md", "{}", skill.name);
            assert!(skill.files[0].1.starts_with("---\n"), "{}", skill.name);
            assert!(!skill.description().is_empty(), "{}", skill.name);
        }
        assert_eq!(description_of("no front matter"), "");
        assert_eq!(
            description_of("---\nname: x\ndescription: \"Does x.\"\n---\n# x\n"),
            "Does x."
        );
    }

    fn router() -> Router {
        Router::new()
            .route("/v1/skills", get(list))
            .route("/v1/skills/{name}/{*path}", get(file))
    }

    async fn call(path: &str) -> (StatusCode, Option<String>, String) {
        let response = router()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            content_type,
            String::from_utf8(body.to_vec()).unwrap(),
        )
    }

    #[tokio::test]
    async fn skills_are_listed_and_served() {
        let (status, _, body) = call("/v1/skills").await;
        assert_eq!(status, StatusCode::OK);
        let skills: Vec<api::Skill> = serde_json::from_str(&body).unwrap();
        let mondenkind = skills.iter().find(|s| s.name == "mondenkind").unwrap();
        assert_eq!(mondenkind.files, ["SKILL.md"]);
        assert!(
            mondenkind.description.starts_with("Network access"),
            "{}",
            mondenkind.description
        );

        let (status, content_type, body) = call("/v1/skills/mondenkind/SKILL.md").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            content_type.as_deref(),
            Some("text/markdown; charset=utf-8")
        );
        assert_eq!(body, SKILLS[0].files[0].1);

        for missing in ["/v1/skills/mondenkind/other.md", "/v1/skills/nope/SKILL.md"] {
            let (status, _, body) = call(missing).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
            let error: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(error["code"], "unknown_skill", "{missing}");
        }
    }
}
