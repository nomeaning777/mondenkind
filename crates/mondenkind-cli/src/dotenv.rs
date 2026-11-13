//! `mondenkind env --dotenv --into FILE`: keeps the variables in a block of a `.env` file
//! that is ProxyBox's own, between two marker lines, and leaves every other line as it is.
//! The file belongs to someone else (an agent, its owner), who writes to it too.

use std::path::{Path, PathBuf};

/// The lines around the block. Anything between them is replaced at every run.
const BEGIN: &str = "# >>> mondenkind >>>";
const END: &str = "# <<< mondenkind <<<";
const NOTE: &str =
    "# Written by `mondenkind env --dotenv --into`; lines between the markers are replaced.";

#[derive(Debug, thiserror::Error)]
pub enum DotenvError {
    #[error("{path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "{path}: {problem}; fix the `{BEGIN}` and `{END}` lines (or remove them) and run again"
    )]
    Markers {
        path: PathBuf,
        problem: &'static str,
    },
    #[error("{path}: something else keeps changing the file; run again when it has settled")]
    Changing { path: PathBuf },
}

/// A variable the file also sets outside the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shadow {
    pub name: String,
    /// Whether the file's own line comes after the block: readers keep the last one.
    pub wins: bool,
}

/// What became of the file.
#[derive(Debug, PartialEq, Eq)]
pub struct Merged {
    /// The new contents, or none when the file already says this.
    pub text: Option<String>,
    pub shadows: Vec<Shadow>,
}

/// `text` with its block holding `lines` (`NAME='value'` lines, each ended by a newline):
/// replaced where it is, or added at the end when there is none. Every byte outside the
/// block stays as it is.
pub fn merge(text: &str, lines: &str) -> Result<Merged, &'static str> {
    // Each line with its ending, so that what is not ours is copied and never rebuilt.
    let existing: Vec<&str> = text.split_inclusive('\n').collect();
    let begins: Vec<usize> = positions(&existing, BEGIN);
    let ends: Vec<usize> = positions(&existing, END);
    let (before, after) = match (begins.as_slice(), ends.as_slice()) {
        ([], []) => (existing.as_slice(), &[][..]),
        ([begin], [end]) if begin < end => (&existing[..*begin], &existing[end + 1..]),
        ([_], [_]) => return Err("the block's end comes before its beginning"),
        ([_], []) => return Err("the block has a beginning and no end"),
        ([], [_]) => return Err("the block has an end and no beginning"),
        _ => return Err("there is more than one block"),
    };
    // The block's own lines end as the line it replaces does, or as the file's first.
    let newline = match begins
        .first()
        .map_or(existing.first(), |begin| existing.get(*begin))
    {
        Some(line) if line.ends_with("\r\n") => "\r\n",
        _ => "\n",
    };

    let mut merged: String = before.concat();
    if begins.is_empty() {
        // A block added to a file starts on a line of its own, after a blank one.
        if before.last().is_some_and(|line| !line.ends_with('\n')) {
            merged.push_str(newline);
        }
        if before.last().is_some_and(|line| !line.trim().is_empty()) {
            merged.push_str(newline);
        }
    }
    for line in [BEGIN, NOTE].into_iter().chain(lines.lines()) {
        merged.push_str(line);
        merged.push_str(newline);
    }
    merged.push_str(END);
    // The end marker keeps the ending it had; the last line of a file may have none.
    match ends.first().map(|end| existing[*end]) {
        Some(line) if !line.ends_with('\n') => {}
        _ => merged.push_str(newline),
    }
    merged.push_str(&after.concat());

    let ours: Vec<&str> = lines.lines().filter_map(name_of).collect();
    let shadowing = |outside: &[&str], wins: bool| {
        let mut shadows: Vec<Shadow> = Vec::new();
        for name in outside.iter().filter_map(|line| name_of(line)) {
            if ours.contains(&name) && !shadows.iter().any(|known| known.name == name) {
                shadows.push(Shadow {
                    name: name.to_owned(),
                    wins,
                });
            }
        }
        shadows
    };
    let mut shadows = shadowing(after, true);
    for shadow in shadowing(before, false) {
        if !shadows.iter().any(|known| known.name == shadow.name) {
            shadows.push(shadow);
        }
    }
    Ok(Merged {
        text: (merged != text).then_some(merged),
        shadows,
    })
}

fn positions(lines: &[&str], marker: &str) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim() == marker)
        .map(|(index, _)| index)
        .collect()
}

/// The variable a line of a `.env` file sets, if it sets one.
fn name_of(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let line = line
        .strip_prefix("export")
        .filter(|rest| rest.starts_with([' ', '\t']))
        .map_or(line, str::trim_start);
    let (name, _) = line.split_once('=')?;
    let name = name.trim_end();
    let valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then_some(name)
}

/// Puts `lines` into the block of the file at `path`, creating the file (for its owner
/// alone: the values may be secrets) when there is none. A link is followed.
///
/// Two runs never interleave: the file's directory is locked for the while. Whoever else
/// writes the file knows nothing of that lock, so the file is read again just before it is
/// replaced, and merged anew if it changed meanwhile.
pub fn update(path: &Path, lines: &str) -> Result<Merged, DotenvError> {
    let failed = |at: &Path| {
        let path = at.to_owned();
        move |source| DotenvError::Write { path, source }
    };
    let directory = |path: &Path| match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        _ => PathBuf::from("."),
    };
    let parent = directory(path);
    std::fs::create_dir_all(&parent).map_err(failed(&parent))?;
    // The file a link leads to is the one replaced, beside itself.
    let path = &std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let parent = directory(path);
    let _lock = lock(&parent).map_err(failed(&parent))?;

    for _ in 0..CHANGED_MEANWHILE_TRIES {
        let text = read(path)?;
        let merged = merge(text.as_deref().unwrap_or_default(), lines).map_err(|problem| {
            DotenvError::Markers {
                path: path.to_owned(),
                problem,
            }
        })?;
        let Some(contents) = &merged.text else {
            return Ok(merged);
        };
        if write(path, contents, text.as_deref())? {
            return Ok(merged);
        }
    }
    Err(DotenvError::Changing {
        path: path.to_owned(),
    })
}

/// How often a file that changed between its reading and its replacing is merged anew.
const CHANGED_MEANWHILE_TRIES: usize = 5;

fn read(path: &Path) -> Result<Option<String>, DotenvError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(DotenvError::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// Holds `directory` locked against other runs until dropped.
fn lock(directory: &Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd as _;

    let handle = std::fs::File::open(directory)?;
    // SAFETY: flock takes a descriptor this function owns and touches no memory.
    if unsafe { libc::flock(handle.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(handle)
}

/// Writes beside the file, under a name of this run's own, and renames over it, so that a
/// reader never sees half of it. The new file is its owner's alone from the start, and
/// takes the old one's mode if any. Nothing is replaced, and `false` returned, when the
/// file no longer says `read_before`.
fn write(path: &Path, contents: &str, read_before: Option<&str>) -> Result<bool, DotenvError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let failed = |at: &Path| {
        let path = at.to_owned();
        move |source| DotenvError::Write { path, source }
    };
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(
        ".mondenkind-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.subsec_nanos())
    ));
    let beside = path.with_file_name(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&beside)
        .map_err(failed(&beside))?;
    let written = file
        .write_all(contents.as_bytes())
        .and_then(|()| match std::fs::metadata(path) {
            Ok(meta) => file.set_permissions(meta.permissions()),
            Err(_) => Ok(()),
        })
        .and_then(|()| file.sync_all());
    drop(file);
    let replaced = written.map_err(failed(&beside)).and_then(|()| {
        if read(path)?.as_deref() != read_before {
            return Ok(false);
        }
        std::fs::rename(&beside, path).map_err(failed(path))?;
        Ok(true)
    });
    if !matches!(replaced, Ok(true)) {
        let _ = std::fs::remove_file(&beside);
    }
    replaced
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINES: &str =
        "SLACK_BOT_TOKEN='mondenkind-injected'\nOPENAI_API_KEY='mondenkind-injected'\n";

    fn block(lines: &str) -> String {
        format!("{BEGIN}\n{NOTE}\n{lines}{END}\n")
    }

    #[test]
    fn a_file_without_a_block_gets_one_at_the_end_and_keeps_its_lines() {
        let merged = merge("", LINES).unwrap();
        assert_eq!(merged.text.as_deref(), Some(block(LINES).as_str()));
        assert!(merged.shadows.is_empty());

        let merged = merge("# mine\nTERMINAL_ENV=local", LINES).unwrap();
        assert_eq!(
            merged.text.unwrap(),
            format!("# mine\nTERMINAL_ENV=local\n\n{}", block(LINES))
        );
    }

    #[test]
    fn a_block_is_replaced_where_it_is_and_nothing_else_changes() {
        let old = format!(
            "FIRST=1\n\n{}\n# added later by its owner\nLAST='2'\n",
            block("STALE='x'\n")
        );
        let merged = merge(&old, LINES).unwrap();
        let new = format!(
            "FIRST=1\n\n{}\n# added later by its owner\nLAST='2'\n",
            block(LINES)
        );
        assert_eq!(merged.text.as_deref(), Some(new.as_str()));
        // Once more, and there is nothing to write.
        assert_eq!(merge(&new, LINES).unwrap().text, None);
    }

    #[test]
    fn line_endings_are_kept() {
        let merged = merge("A=1\r\n", "B='2'\n").unwrap();
        assert_eq!(
            merged.text.unwrap(),
            format!("A=1\r\n\r\n{BEGIN}\r\n{NOTE}\r\nB='2'\r\n{END}\r\n")
        );
        // Lines that are not the block's are copied byte for byte, mixed endings, trailing
        // blanks, a last line without an ending and all.
        let old = format!("A=1\r\nB=2  \n\n{BEGIN}\nSTALE=1\n{END}\n\tC=3\r\nD=4");
        let merged = merge(&old, "E='5'\n").unwrap();
        assert_eq!(
            merged.text.unwrap(),
            format!("A=1\r\nB=2  \n\n{BEGIN}\n{NOTE}\nE='5'\n{END}\n\tC=3\r\nD=4")
        );
        let merged = merge(&format!("{BEGIN}\n{END}"), "E='5'\n").unwrap();
        assert_eq!(
            merged.text.unwrap(),
            format!("{BEGIN}\n{NOTE}\nE='5'\n{END}")
        );
    }

    #[test]
    fn variables_the_file_sets_itself_are_reported_with_who_wins() {
        let old = format!(
            "export OPENAI_API_KEY=mine\n#SLACK_BOT_TOKEN=commented\n{}SLACK_BOT_TOKEN = later\nOTHER=1\n",
            block("")
        );
        let merged = merge(&old, LINES).unwrap();
        assert_eq!(
            merged.shadows,
            vec![
                Shadow {
                    name: "SLACK_BOT_TOKEN".into(),
                    wins: true
                },
                Shadow {
                    name: "OPENAI_API_KEY".into(),
                    wins: false
                },
            ]
        );
    }

    #[test]
    fn broken_markers_are_refused_and_not_guessed_at() {
        assert!(merge(&format!("{BEGIN}\nA=1\n"), LINES).is_err());
        assert!(merge(&format!("A=1\n{END}\n"), LINES).is_err());
        assert!(merge(&format!("{END}\n{BEGIN}\n"), LINES).is_err());
        assert!(merge(&format!("{}{}", block(""), block("")), LINES).is_err());
    }

    #[test]
    fn the_file_is_created_for_its_owner_alone_and_an_old_one_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "mondenkind-dotenv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("hermes").join(".env");
        let merged = update(&path, LINES).unwrap();
        assert!(merged.text.is_some());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), block(LINES));
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);

        // The same again writes nothing; a change keeps the mode the owner gave the file.
        assert_eq!(update(&path, LINES).unwrap().text, None);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        update(&path, "A='1'\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), block("A='1'\n"));
        assert_eq!(mode(&path), 0o640);
        let left: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from(".env")]);

        // A link is followed: the file it leads to changes, and the link stays one.
        let link = dir.join("link.env");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        update(&link, LINES).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), block(LINES));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_that_changed_since_it_was_read_is_not_replaced() {
        let dir = std::env::temp_dir().join(format!(
            "mondenkind-dotenv-changed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        std::fs::write(&path, "A=1\nB=2\n").unwrap();
        // Read as `A=1`, and written to by someone else since.
        assert!(!write(&path, "ours\n", Some("A=1\n")).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "A=1\nB=2\n");
        assert!(write(&path, "ours\n", Some("A=1\nB=2\n")).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "ours\n");
        // Many runs at once: each finds a whole file and leaves a whole file.
        let runs: Vec<_> = (0..8)
            .map(|n| {
                let path = path.clone();
                std::thread::spawn(move || update(&path, &format!("N='{n}'\n")).unwrap())
            })
            .collect();
        for run in runs {
            run.join().unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("ours\n\n# >>> mondenkind >>>\n"), "{text}");
        assert_eq!(text.matches(BEGIN).count(), 1);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
