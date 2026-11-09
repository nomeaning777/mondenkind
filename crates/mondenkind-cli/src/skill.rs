//! Installing the skills ProxyBox hands out: one directory per skill under each agent's
//! skill directory, as the Agent Skills format has it.

use std::path::{Component, Path, PathBuf};

use mondenkind_api as api;

/// Whose skill directory to install into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Agent {
    /// Claude Code's own: `~/.claude/skills`.
    Claude,
    /// The shared Agent Skills location, `~/.agents/skills`, read by Codex and others.
    Agents,
    /// Hermes Agent's: `~/.hermes/skills` (docs/hermes.md).
    Hermes,
}

impl Agent {
    const ALL: [Agent; 3] = [Agent::Claude, Agent::Agents, Agent::Hermes];

    fn dir(self, home: &Path) -> PathBuf {
        match self {
            Agent::Claude => home.join(".claude").join("skills"),
            Agent::Agents => home.join(".agents").join("skills"),
            Agent::Hermes => home.join(".hermes").join("skills"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SkillError {
    #[error("HOME is not set, so the agents' directories are unknown; pass --dir")]
    NoHome,
    #[error("ProxyBox offers no skill named {0:?}; see `mondenkind skill list`")]
    Unknown(String),
    #[error("skill {skill}: file {file:?} would land outside the skill's directory")]
    Escape { skill: String, file: String },
    #[error("could not write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// The directories to install into: `dirs` as given, plus the agents' own for `into`; both
/// agents' when neither is given.
pub fn targets(into: &[Agent], dirs: &[PathBuf]) -> Result<Vec<PathBuf>, SkillError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| !home.as_os_str().is_empty());
    targets_in(into, dirs, home.as_deref())
}

/// The directories to install into for the user whose home is `home`.
pub fn targets_in_home(
    into: &[Agent],
    dirs: &[PathBuf],
    home: &Path,
) -> Result<Vec<PathBuf>, SkillError> {
    targets_in(into, dirs, Some(home))
}

fn targets_in(
    into: &[Agent],
    dirs: &[PathBuf],
    home: Option<&Path>,
) -> Result<Vec<PathBuf>, SkillError> {
    let agents: &[Agent] = if into.is_empty() && dirs.is_empty() {
        &Agent::ALL
    } else {
        into
    };
    let mut targets: Vec<PathBuf> = dirs.to_vec();
    if !agents.is_empty() {
        let home = home.ok_or(SkillError::NoHome)?;
        targets.extend(agents.iter().map(|agent| agent.dir(home)));
    }
    let mut seen = std::collections::BTreeSet::new();
    targets.retain(|target| seen.insert(target.clone()));
    Ok(targets)
}

/// The skills to install: every one offered, or the named ones, each of which must be offered.
pub fn choose<'a>(
    offered: &'a [api::Skill],
    names: &[String],
) -> Result<Vec<&'a api::Skill>, SkillError> {
    if names.is_empty() {
        return Ok(offered.iter().collect());
    }
    names
        .iter()
        .map(|name| {
            offered
                .iter()
                .find(|skill| &skill.name == name)
                .ok_or_else(|| SkillError::Unknown(name.clone()))
        })
        .collect()
}

/// Writes `files` as `<target>/<name>/<file>`, replacing an older copy of the skill, and
/// returns the skill's directory.
pub fn write(target: &Path, name: &str, files: &[(String, String)]) -> Result<PathBuf, SkillError> {
    let dir = target.join(name);
    for (file, _) in files {
        let path = Path::new(file);
        let escapes = path.is_absolute()
            || path
                .components()
                .any(|c| !matches!(c, Component::Normal(_)));
        if escapes {
            return Err(SkillError::Escape {
                skill: name.to_owned(),
                file: file.clone(),
            });
        }
    }
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| SkillError::Write { path, source }
    };
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(io(&dir))?;
    }
    for (file, contents) in files {
        let path = dir.join(file);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io(parent))?;
        }
        std::fs::write(&path, contents).map_err(io(&path))?;
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skill(name: &str) -> api::Skill {
        api::Skill {
            name: name.into(),
            description: format!("{name} does things"),
            files: vec!["SKILL.md".into()],
        }
    }

    #[test]
    fn targets_are_the_agents_directories_unless_told_otherwise() {
        let home = Path::new("/home/alice");
        assert_eq!(
            targets_in(&[], &[], Some(home)).unwrap(),
            [
                PathBuf::from("/home/alice/.claude/skills"),
                PathBuf::from("/home/alice/.agents/skills"),
                PathBuf::from("/home/alice/.hermes/skills")
            ]
        );
        assert_eq!(
            targets_in(&[Agent::Claude], &[], Some(home)).unwrap(),
            [PathBuf::from("/home/alice/.claude/skills")]
        );
        let project = PathBuf::from(".claude/skills");
        assert_eq!(
            targets_in(&[], std::slice::from_ref(&project), Some(home)).unwrap(),
            std::slice::from_ref(&project)
        );
        assert_eq!(
            targets_in(
                &[Agent::Agents],
                &[project.clone(), project.clone()],
                Some(home)
            )
            .unwrap(),
            [project, PathBuf::from("/home/alice/.agents/skills")]
        );
        assert!(matches!(
            targets_in(&[], &[], None),
            Err(SkillError::NoHome)
        ));
        assert!(targets_in(&[], &[PathBuf::from("x")], None).is_ok());
    }

    #[test]
    fn named_skills_must_be_offered() {
        let offered = [skill("a"), skill("b")];
        let all: Vec<&str> = choose(&offered, &[])
            .unwrap()
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(all, ["a", "b"]);
        let some: Vec<&str> = choose(&offered, &["b".into()])
            .unwrap()
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(some, ["b"]);
        assert!(matches!(choose(&offered, &["c".into()]), Err(SkillError::Unknown(n)) if n == "c"));
    }

    #[test]
    fn a_skill_is_written_whole_and_replaces_its_older_copy() {
        let target = std::env::temp_dir().join(format!(
            "mondenkind-skill-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let files = [
            ("SKILL.md".to_owned(), "---\nname: x\n---\n".to_owned()),
            ("references/more.md".to_owned(), "more".to_owned()),
        ];
        let dir = write(&target, "x", &files).unwrap();
        assert_eq!(dir, target.join("x"));
        assert_eq!(
            std::fs::read_to_string(dir.join("SKILL.md")).unwrap(),
            files[0].1
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("references/more.md")).unwrap(),
            "more"
        );
        // Another skill next to it is not touched; a stale file of this one goes.
        std::fs::create_dir_all(target.join("y")).unwrap();
        std::fs::write(target.join("y/SKILL.md"), "y").unwrap();
        std::fs::write(dir.join("stale.md"), "old").unwrap();
        write(&target, "x", &files[..1]).unwrap();
        assert!(!dir.join("stale.md").exists());
        assert!(!dir.join("references").exists());
        assert_eq!(
            std::fs::read_to_string(target.join("y/SKILL.md")).unwrap(),
            "y"
        );
        // Files may not climb out of the skill's directory.
        let escape = [("../evil.md".to_owned(), "x".to_owned())];
        assert!(matches!(
            write(&target, "x", &escape),
            Err(SkillError::Escape { .. })
        ));
        let absolute = [("/tmp/evil.md".to_owned(), "x".to_owned())];
        assert!(matches!(
            write(&target, "x", &absolute),
            Err(SkillError::Escape { .. })
        ));
        std::fs::remove_dir_all(&target).unwrap();
    }
}
