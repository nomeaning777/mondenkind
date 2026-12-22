//! The `docker` command, which is all `mondenkind local` drives Docker with: the user's own,
//! so that contexts, rootless engines and Docker Desktop are as they set them up.

use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use super::LocalError;

/// The oldest Docker Engine `local` runs on: the first whose bridge networks can be isolated
/// from the host (`gateway_mode_ipv4=isolated`). On an older one an environment would reach
/// what listens on the host's every address.
const OLDEST_ENGINE: u64 = 28;

/// A `docker` invocation with `args`.
pub fn command<I, S>(args: I) -> Command
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut command = Command::new("docker");
    command.args(args);
    command
}

/// Runs `docker args` and returns what it printed, without the last newline.
pub fn output<I, S>(args: I) -> Result<String, LocalError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    captured(command(args), None)
}

/// Runs `docker args` with `input` on its standard input.
pub fn output_with<I, S>(args: I, input: &[u8]) -> Result<String, LocalError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    captured(command(args), Some(input))
}

/// Runs `docker args` with its progress on this terminal's standard error, as builds and
/// pulls take long enough for people to want to see them.
pub fn visibly<I, S>(args: I, input: Option<&[u8]>) -> Result<(), LocalError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut command = command(args);
    command.stdout(std::io::stderr());
    let what = describe(&command);
    let status = feed(command, input)?
        .wait()
        .map_err(|source| LocalError::Start {
            program: "docker".to_owned(),
            source,
        })?;
    if status.success() {
        return Ok(());
    }
    Err(LocalError::Docker {
        command: what,
        detail: "its output is above".to_owned(),
    })
}

/// Whether `docker args` succeeds, saying nothing.
pub fn succeeds<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    command(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Starts `command` with `input` on its standard input, or nothing.
fn feed(mut command: Command, input: Option<&[u8]>) -> Result<std::process::Child, LocalError> {
    let start = |source| LocalError::Start {
        program: "docker".to_owned(),
        source,
    };
    command.stdin(match input {
        Some(_) => Stdio::piped(),
        None => Stdio::null(),
    });
    let mut child = command.spawn().map_err(start)?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // A command that did not want it all says why by how it ends.
        let _ = stdin.write_all(input);
    }
    Ok(child)
}

fn captured(mut command: Command, input: Option<&[u8]>) -> Result<String, LocalError> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let what = describe(&command);
    let output = feed(command, input)?
        .wait_with_output()
        .map_err(|source| LocalError::Start {
            program: "docker".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(LocalError::Docker {
            command: what,
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim_end_matches('\n')
        .to_owned())
}

/// The start of a command, for people: what it does, without the many options after it.
fn describe(command: &Command) -> String {
    let words: Vec<String> = std::iter::once(command.get_program())
        .chain(command.get_args())
        .take(3)
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    words.join(" ")
}

/// Checks that there is a Docker Engine, and one that can isolate environments.
pub fn check() -> Result<(), LocalError> {
    let version = output(["version", "--format", "{{.Server.Version}}"])?;
    if major(&version).is_some_and(|major| major < OLDEST_ENGINE) {
        return Err(LocalError::OldEngine {
            version,
            oldest: OLDEST_ENGINE,
        });
    }
    Ok(())
}

/// The first number of a version. None for one that does not start with a number (a build
/// from source, say), which is let through.
fn major(version: &str) -> Option<u64> {
    version.split('.').next()?.parse().ok()
}

/// Whether the image is here already.
pub fn has_image(image: &str) -> bool {
    succeeds(["image", "inspect", image])
}

/// Whether the container is there and running.
pub fn is_running(container: &str) -> bool {
    output([
        "container",
        "inspect",
        "--format",
        "{{.State.Running}}",
        container,
    ])
    .is_ok_and(|running| running == "true")
}

/// The address `container` has on `network`. One that does not run has none.
pub fn address(container: &str, network: &str) -> Result<Option<Ipv4Addr>, LocalError> {
    let address = output([
        "container",
        "inspect",
        "--format",
        &format!(
            "{{{{with index .NetworkSettings.Networks {network:?}}}}}{{{{.IPAddress}}}}{{{{end}}}}"
        ),
        container,
    ])?;
    // Docker has "invalid IP" for none in some versions, and nothing in others.
    Ok(address.parse().ok())
}

/// The running container that has `address` on `network`, as its id and name.
pub fn holder(network: &str, address: Ipv4Addr) -> Result<Option<(String, String)>, LocalError> {
    let listing = output([
        "network",
        "inspect",
        "--format",
        "{{range $id, $container := .Containers}}{{$id}} {{$container.Name}} {{$container.IPv4Address}}\n{{end}}",
        network,
    ])?;
    Ok(holder_in(&listing, address))
}

/// The container of `listing`, as [`holder`] has Docker list them, that has `address`.
fn holder_in(listing: &str, address: Ipv4Addr) -> Option<(String, String)> {
    listing.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let (id, name, with) = (fields.next()?, fields.next()?, fields.next()?);
        let held = with.split('/').next()?.parse::<Ipv4Addr>().ok()?;
        (held == address).then(|| (id.to_owned(), name.to_owned()))
    })
}

/// The ids of the containers `filter` matches, those that do not run included.
pub fn containers(filter: &str) -> Result<Vec<String>, LocalError> {
    let ids = output([
        "container",
        "ls",
        "--all",
        "--no-trunc",
        "--filter",
        filter,
        "--format",
        "{{.ID}}",
    ])?;
    Ok(ids.lines().map(str::to_owned).collect())
}

/// Writes `text` to `path` in the container, which need not run.
pub fn write(container: &str, path: &str, text: &str) -> Result<(), LocalError> {
    // `docker cp -` takes a tar archive, which carries the mode and needs no file here.
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    output_with(
        ["cp", "-", &format!("{container}:{dir}/")],
        &tar(name, text.as_bytes(), 0o644),
    )
    .map(|_| ())
}

/// A tar archive of one file, root's.
fn tar(name: &str, contents: &[u8], mode: u32) -> Vec<u8> {
    let mut header = [0_u8; 512];
    let mut put = |at: usize, text: &str| {
        header[at..at + text.len()].copy_from_slice(text.as_bytes());
    };
    put(0, name);
    put(100, &format!("{mode:07o}"));
    put(108, "0000000");
    put(116, "0000000");
    put(124, &format!("{:011o}", contents.len()));
    put(136, "00000000000");
    put(148, "        ");
    put(156, "0");
    put(257, "ustar\u{0}00");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut archive = header.to_vec();
    archive.extend_from_slice(contents);
    // The contents fill whole blocks, and two empty ones end the archive.
    archive.resize(archive.len().next_multiple_of(512) + 1024, 0);
    archive
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_engine_is_told_old_by_its_first_number() {
        assert_eq!(major("29.10.1"), Some(29));
        assert_eq!(major("27.5.1-rd"), Some(27));
        assert_eq!(major("dev"), None);
    }

    #[test]
    fn the_holder_of_an_address_is_the_container_listed_with_it() {
        let listing =
            "1a2b proxybox 10.213.0.2/28\n3c4d app 10.213.0.3/28\n5e6f db 10.213.0.30/28\n";
        let holder = |last| holder_in(listing, Ipv4Addr::new(10, 213, 0, last));
        assert_eq!(holder(3), Some(("3c4d".to_owned(), "app".to_owned())));
        assert_eq!(holder(30).map(|(_, name)| name), Some("db".to_owned()));
        assert_eq!(holder(4), None);
        assert_eq!(holder_in("", Ipv4Addr::new(10, 213, 0, 3)), None);
    }

    #[test]
    fn a_file_is_copied_in_as_an_archive_tar_reads() {
        let archive = tar("proxybox.toml", b"[dns]\n", 0o644);
        assert_eq!(archive.len(), 512 + 512 + 1024);
        let mut child = Command::new("tar")
            .args(["-xO", "-f", "-", "proxybox.toml"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&archive).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"[dns]\n");
    }
}
