//! Asking the user on their desktop, with what the system brings: `notify-send` on Linux, a
//! dialog of `osascript`'s on macOS, a message box of PowerShell's from WSL. A thin layer:
//! what is asked, and what an answer does, is [`super::requests`]'.

use std::process::Stdio;

use super::LocalError;
use super::requests::Question;

/// How many buttons a dialog of macOS's has at most.
const DIALOG_BUTTONS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notifier {
    /// A notification with buttons, through the desktop's notification server.
    NotifySend,
    /// A dialog on macOS.
    Osascript,
    /// A message box on the Windows around WSL.
    PowerShell,
}

impl Notifier {
    /// What this machine has. None on a machine without a desktop, say: the requests are then
    /// decided with `mondenkind local requests` alone.
    pub fn find() -> Option<Self> {
        let version = std::fs::read_to_string("/proc/version").unwrap_or_default();
        Self::choose(
            cfg!(target_os = "macos"),
            version.to_ascii_lowercase().contains("microsoft"),
            |program| crate::setup::which(program).is_some(),
        )
    }

    fn choose(macos: bool, wsl: bool, has: impl Fn(&str) -> bool) -> Option<Self> {
        match () {
            () if macos => Some(Self::Osascript),
            () if wsl && has("powershell.exe") => Some(Self::PowerShell),
            () if has("notify-send") => Some(Self::NotifySend),
            () => None,
        }
    }
}

/// Puts `question` before the user and waits for what they choose: the choice's index, or
/// none when they chose nothing.
pub async fn ask(notifier: Notifier, question: &Question) -> Result<Option<usize>, LocalError> {
    let labels: Vec<&str> = question
        .choices
        .iter()
        .map(|choice| choice.label.as_str())
        .collect();
    let (mut command, input) = command(notifier, &question.title, &question.text, &labels);
    let said = run(&mut command, input).await?;
    Ok(chosen(notifier, &said, &labels))
}

/// Shows `text`, with nothing to choose.
pub async fn tell(notifier: Notifier, title: &str, text: &str) {
    let (mut command, input) = command(notifier, title, text, &[]);
    let _ = run(&mut command, input).await;
}

async fn run(
    command: &mut tokio::process::Command,
    input: Option<String>,
) -> Result<String, LocalError> {
    use tokio::io::AsyncWriteExt;

    let program = command
        .as_std()
        .get_program()
        .to_string_lossy()
        .into_owned();
    let start = |source| LocalError::Start {
        program: program.clone(),
        source,
    };
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(start)?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.unwrap_or_default().as_bytes()).await;
    }
    let output = child.wait_with_output().await.map_err(start)?;
    if !output.status.success() {
        return Err(LocalError::Notify {
            program,
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// The command that shows `title` and `text` with a button for each of `labels`, and what it
/// reads on its standard input. What an environment wrote is an argument or input, never
/// part of a script.
fn command(
    notifier: Notifier,
    title: &str,
    text: &str,
    labels: &[&str],
) -> (tokio::process::Command, Option<String>) {
    match notifier {
        Notifier::NotifySend => {
            let mut command = tokio::process::Command::new("notify-send");
            command.args(["--app-name=mondenkind", "--urgency=critical"]);
            for (index, label) in labels.iter().enumerate() {
                command.arg(format!("--action={index}={label}"));
            }
            if !labels.is_empty() {
                command.arg("--wait");
            }
            command.args(["--", title, &escaped(text)]);
            (command, None)
        }
        Notifier::Osascript => {
            let mut command = tokio::process::Command::new("osascript");
            for line in OSASCRIPT.lines() {
                command.args(["-e", line]);
            }
            let ok = ["OK"];
            let labels = if labels.is_empty() { &ok[..] } else { labels };
            // The last is the one a careless return key presses: Deny.
            command.args([title, text]);
            command.args(&labels[labels.len().saturating_sub(DIALOG_BUTTONS)..]);
            (command, None)
        }
        Notifier::PowerShell => {
            let mut command = tokio::process::Command::new("powershell.exe");
            command.args(["-NoProfile", "-NonInteractive", "-EncodedCommand"]);
            command.arg(encoded_command(POWERSHELL));
            let mut text = text.to_owned();
            let first = labels.first().copied().unwrap_or_default();
            if labels.len() > 1 {
                text.push_str(&format!("\n\nYes: {first}\nNo: Deny\nCancel: decide later"));
            }
            let buttons = match labels.len() {
                0 => "OK",
                1 => "OKCancel",
                _ => "YesNoCancel",
            };
            use base64::Engine;
            let encode = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
            let input = format!("{buttons}\n{}\n{}\n", encode(title), encode(&text));
            (command, Some(input))
        }
    }
}

/// `title text button...`: the last button is the default.
const OSASCRIPT: &str = r#"on run argv
set labels to items 3 thru -1 of argv
set answer to display dialog (item 2 of argv) with title (item 1 of argv) buttons labels default button (count of labels)
return button returned of answer
end run"#;

/// Reads the buttons, and the title and the text in base64, so that their encoding does not
/// depend on the console's.
const POWERSHELL: &str = r#"
Add-Type -AssemblyName System.Windows.Forms
$buttons = [Console]::In.ReadLine()
$read = { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine())) }
$title = & $read
$text = & $read
$top = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true }
[System.Windows.Forms.MessageBox]::Show($top, $text, $title, $buttons, 'Question').ToString()
"#;

/// A script as `-EncodedCommand` takes it: UTF-16LE in base64.
fn encoded_command(script: &str) -> String {
    use base64::Engine;

    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// `text` for a notification's body, which takes some markup.
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Which of `labels` the user chose, by what the command printed.
fn chosen(notifier: Notifier, said: &str, labels: &[&str]) -> Option<usize> {
    match notifier {
        Notifier::NotifySend => said.parse().ok().filter(|index| *index < labels.len()),
        Notifier::Osascript => labels.iter().position(|label| *label == said),
        Notifier::PowerShell => match said {
            "Yes" | "OK" => Some(0),
            "No" => labels.len().checked_sub(1),
            _ => None,
        },
    }
    .filter(|_| !labels.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LABELS: [&str; 3] = ["Allow for 1h", "Allow this session", "Deny"];

    fn arguments(command: &tokio::process::Command) -> Vec<String> {
        command
            .as_std()
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn each_system_asks_with_what_it_has() {
        let all = |_: &str| true;
        assert_eq!(
            Notifier::choose(false, false, all),
            Some(Notifier::NotifySend)
        );
        assert_eq!(
            Notifier::choose(false, true, all),
            Some(Notifier::PowerShell)
        );
        assert_eq!(
            Notifier::choose(true, false, |_| false),
            Some(Notifier::Osascript)
        );
        assert_eq!(Notifier::choose(false, false, |_| false), None);
    }

    #[test]
    fn what_an_environment_wrote_is_neither_an_option_nor_markup() {
        let (command, _) = command(
            Notifier::NotifySend,
            "app asks for access",
            "--icon=x <b>a & b</b>",
            &LABELS,
        );
        let arguments = arguments(&command);
        assert!(arguments.contains(&"--action=1=Allow this session".to_owned()));
        assert_eq!(
            arguments[arguments.len() - 3..],
            [
                "--",
                "app asks for access",
                "--icon=x &lt;b&gt;a &amp; b&lt;/b&gt;"
            ]
        );
    }

    #[test]
    fn an_answer_is_one_of_the_choices_or_none() {
        for (notifier, said, choice) in [
            (Notifier::NotifySend, "1", Some(1)),
            (Notifier::NotifySend, "", None),
            (Notifier::NotifySend, "7", None),
            (Notifier::Osascript, "Deny", Some(2)),
            (Notifier::Osascript, "", None),
            (Notifier::PowerShell, "Yes", Some(0)),
            (Notifier::PowerShell, "No", Some(2)),
            (Notifier::PowerShell, "Cancel", None),
        ] {
            assert_eq!(
                chosen(notifier, said, &LABELS),
                choice,
                "{notifier:?} {said}"
            );
        }
        // With Deny alone, OK on a message box is that.
        assert_eq!(chosen(Notifier::PowerShell, "OK", &["Deny"]), Some(0));
        assert_eq!(chosen(Notifier::PowerShell, "OK", &[]), None);
    }

    #[test]
    fn the_message_box_is_told_its_text_in_base64() {
        let (_, input) = command(Notifier::PowerShell, "題", "x", &LABELS);
        let input = input.unwrap();
        let lines: Vec<&str> = input.lines().collect();
        assert_eq!(lines[0], "YesNoCancel");
        assert_eq!(lines[1], "6aGM");
    }
}
