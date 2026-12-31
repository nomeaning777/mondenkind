//! The built-in inspectors of request rules (`[[request_rules]]`, `docs/request-rules.md`):
//! what each knows of a service's API. Which methods and paths of a host the service is used
//! through ([`route`]), and what in a request's body has the service reach out on its own
//! ([`judge`]): tools that fetch pages or call MCP servers, content by URL, and references to
//! configuration the service keeps, which the body does not show.
//!
//! The lists are of what is let through. A tool whose kind is not in them is refused until
//! it is added, as is a path. What a request holds as conversation (the arguments of tool
//! calls, their results as text, messages) is not judged: only the places the APIs give
//! to tools and to content by URL are read, and the rest of a body is skipped unread.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use mondenkind_core::{DomainName, Inspector};
use serde::de::{DeserializeOwned, IgnoredAny};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub mod anthropic;
pub mod openai;
mod parse;

pub use parse::ToolKinds;

/// What an inspector makes of a request's method and path on a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Let through as it is; its body is not read.
    Head,
    /// Let through when its body passes, read as this.
    Body(BodyKind),
    /// Refused, as a feature the rule does not allow: why, in a few words.
    Feature(&'static str),
    /// Not among the requests the inspector lets through.
    Unlisted,
}

/// What a body is read as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyKind {
    /// OpenAI's Responses API (`/v1/responses`, Codex's `/backend-api/codex/responses`).
    OpenAiResponses,
    /// OpenAI's Chat Completions.
    OpenAiChat,
    /// Codex's own web search (`/alpha/search`).
    OpenAiSearch,
    /// Codex's image edits: images given as data, or as files uploaded already.
    OpenAiImageEdit,
    /// The Claude API's Messages (and their token counts).
    AnthropicMessages,
}

/// Which methods and paths of a host an inspector lets through.
pub fn route(inspector: Inspector, host: &DomainName, method: &str, path: &str) -> Route {
    match inspector {
        Inspector::OpenAi => openai::route(host.as_str(), method, path),
        Inspector::Anthropic => anthropic::route(host.as_str(), method, path),
    }
}

/// The route of the first entry of `table` whose method and path pattern the request's are.
fn lookup(table: &[(&[&str], &str, Route)], method: &str, path: &str) -> Route {
    table
        .iter()
        .filter(|(methods, _, _)| methods.contains(&method))
        .find(|(_, pattern, _)| {
            pattern
                .parse::<mondenkind_core::PathPattern>()
                .expect("the tables' patterns are valid")
                .matches(path)
        })
        .map_or(Route::Unlisted, |(_, _, route)| *route)
}

/// Something a rule refuses in a request, or would, observing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// What was found, in a few plain words; no content of the request.
    pub reason: String,
    /// What to do about it.
    pub advice: String,
}

impl Finding {
    pub fn new(reason: impl Into<String>, advice: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            advice: advice.into(),
        }
    }
}

/// What a body was found to hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Judged {
    /// The kinds of tools it declares, for the record.
    pub tools: ToolKinds,
    /// The first thing refused in it, if any.
    pub finding: Option<Finding>,
}

/// Why a body could not be judged.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    #[error("the body is coded as {0}, which ProxyBox does not decode")]
    Coding(String),
    #[error("the body is over {0} bytes, once decompressed")]
    TooLarge(u64),
    #[error("the body could not be read as JSON: {0}")]
    NotJson(String),
}

impl Unreadable {
    /// The status a request refused for it gets.
    pub fn status(&self) -> http::StatusCode {
        match self {
            Unreadable::Coding(_) => http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Unreadable::TooLarge(_) => http::StatusCode::PAYLOAD_TOO_LARGE,
            Unreadable::NotJson(_) => http::StatusCode::BAD_REQUEST,
        }
    }
}

/// How a body is coded, by its `Content-Encoding`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Coding {
    Identity,
    Gzip,
    Zstd,
    /// Any other, or more than one.
    Other(String),
}

impl Coding {
    pub fn of(headers: &http::HeaderMap) -> Self {
        let codings: Vec<String> = headers
            .get_all(http::header::CONTENT_ENCODING)
            .iter()
            .flat_map(|value| value.to_str().unwrap_or("?").split(','))
            .map(|coding| coding.trim().to_ascii_lowercase())
            .filter(|coding| !coding.is_empty() && coding != "identity")
            .collect();
        match codings.as_slice() {
            [] => Coding::Identity,
            [one] if one == "gzip" || one == "x-gzip" => Coding::Gzip,
            [one] if one == "zstd" => Coding::Zstd,
            _ => Coding::Other(codings.join(", ")),
        }
    }
}

/// Judges `body`, coded as `coding`, as `kind`, reading no more than `limit` bytes of it once
/// decompressed. Synchronous, and as slow as the body is long: for a blocking thread.
pub fn judge(
    kind: BodyKind,
    coding: &Coding,
    body: &[u8],
    limit: u64,
) -> Result<Judged, Unreadable> {
    // The limit holds for the body as it came, too.
    if body.len() as u64 > limit {
        return Err(Unreadable::TooLarge(limit));
    }
    match coding {
        Coding::Identity => judge_with(kind, Source::Slice(body)),
        Coding::Gzip => judge_with(
            kind,
            Source::Reader(Box::new(Limited::new(
                flate2::read::MultiGzDecoder::new(body),
                limit,
            ))),
        )
        .map_err(|unreadable| over_or(unreadable, limit)),
        Coding::Zstd => judge_with(
            kind,
            Source::Reader(Box::new(Limited::new(ZstdFrames::new(body), limit))),
        )
        .map_err(|unreadable| over_or(unreadable, limit)),
        Coding::Other(coding) => Err(Unreadable::Coding(coding.clone())),
    }
}

/// What the error of reading through a [`Limited`] was: its limit reached, or another.
fn over_or(unreadable: Unreadable, limit: u64) -> Unreadable {
    match &unreadable {
        Unreadable::NotJson(text) if text.contains(OVER_THE_LIMIT) => Unreadable::TooLarge(limit),
        _ => unreadable,
    }
}

/// Where a body is read from: whole, or decompressed as it is read.
enum Source<'a> {
    Slice(&'a [u8]),
    Reader(Box<dyn Read + 'a>),
}

impl Source<'_> {
    fn parse<T: DeserializeOwned>(self) -> Result<T, Unreadable> {
        let parsed = match self {
            Source::Slice(bytes) => serde_json::from_slice(bytes),
            Source::Reader(reader) => {
                serde_json::from_reader(std::io::BufReader::with_capacity(64 * 1024, reader))
            }
        };
        parsed.map_err(|error| Unreadable::NotJson(error.to_string()))
    }
}

fn judge_with(kind: BodyKind, source: Source<'_>) -> Result<Judged, Unreadable> {
    match kind {
        BodyKind::OpenAiResponses => Ok(openai::judge_responses(source.parse()?)),
        BodyKind::OpenAiChat => Ok(openai::judge_chat(source.parse()?)),
        BodyKind::OpenAiSearch => Ok(openai::judge_search(source.parse()?)),
        BodyKind::OpenAiImageEdit => Ok(openai::judge_image_edit(source.parse()?)),
        BodyKind::AnthropicMessages => Ok(anthropic::judge_messages(source.parse()?)),
    }
}

/// A reader that fails once more than its limit has come through it.
struct Limited<R> {
    inner: R,
    left: u64,
}

/// The error a [`Limited`] fails with, told from others by its text.
const OVER_THE_LIMIT: &str = "the decompressed body is over the limit";

impl<R> Limited<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self { inner, left: limit }
    }
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // One byte more than is left, to tell a body of exactly the limit from a longer one.
        let room = usize::try_from(self.left.saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let read = self.inner.read(&mut buf[..room])?;
        if read as u64 > self.left {
            return Err(std::io::Error::other(OVER_THE_LIMIT));
        }
        self.left -= read as u64;
        Ok(read)
    }
}

/// The largest window a zstd frame may ask for: 32 MiB. Clients compress requests with far
/// smaller ones (Codex: level 3, 2 MiB); a larger one would only cost memory.
const ZSTD_MAX_WINDOW: u64 = 32 * 1024 * 1024;

/// What a zstd body decompresses to: every frame in it, one after the other, skippable frames
/// skipped, as a zstd decoder at the service reads it. Reading the first frame alone would
/// judge a body by its start, and send the rest on unjudged.
struct ZstdFrames<'a> {
    rest: &'a [u8],
    frame: Option<ruzstd::decoding::StreamingDecoder<&'a [u8], ruzstd::decoding::FrameDecoder>>,
}

impl<'a> ZstdFrames<'a> {
    fn new(body: &'a [u8]) -> Self {
        Self {
            rest: body,
            frame: None,
        }
    }
}

impl Read for ZstdFrames<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(frame) = &mut self.frame {
                let read = frame.read(buf)?;
                if read > 0 {
                    return Ok(read);
                }
                self.rest = frame.get_ref();
                self.frame = None;
            }
            if self.rest.is_empty() {
                return Ok(0);
            }
            match ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                self.rest,
                ZSTD_MAX_WINDOW,
            ) {
                Ok(frame) => self.frame = Some(frame),
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    // The magic number and the length, then what they say to skip.
                    let skipped = 8 + length as usize;
                    self.rest = self.rest.get(skipped..).ok_or_else(|| {
                        std::io::Error::other("zstd: a skippable frame runs past the end")
                    })?;
                }
                Err(error) => return Err(std::io::Error::other(format!("zstd: {error}"))),
            }
        }
    }
}

/// A field whose presence is all that matters: anything but `null`.
pub(crate) type Present = Option<IgnoredAny>;

/// How many bodies are read and held at once, and how long a request waits for its turn.
///
/// A body is held in memory from the moment it is read until it has gone on, so the number
/// of them is limited: many small ones, a few large ones. A request whose length is not
/// known ahead (no `Content-Length`) waits as a large one.
pub struct BodySlots {
    small: Arc<Semaphore>,
    large: Arc<Semaphore>,
    wait: Duration,
}

/// The largest body read as a small one: 1 MiB.
pub const SMALL_BODY: u64 = 1024 * 1024;
/// How many small bodies are read and held at once.
pub const SMALL_SLOTS: usize = 32;
/// How many larger bodies are, one at a time.
pub const LARGE_SLOTS: usize = 1;
/// How long a request a rule enforces on waits for its body's turn before it is answered
/// `503`.
pub const SLOT_WAIT: Duration = Duration::from_secs(60);

impl Default for BodySlots {
    fn default() -> Self {
        Self::new(SMALL_SLOTS, LARGE_SLOTS, SLOT_WAIT)
    }
}

impl BodySlots {
    pub fn new(small: usize, large: usize, wait: Duration) -> Self {
        Self {
            small: Arc::new(Semaphore::new(small)),
            large: Arc::new(Semaphore::new(large)),
            wait,
        }
    }

    fn for_length(&self, length: Option<u64>) -> &Arc<Semaphore> {
        match length {
            Some(length) if length <= SMALL_BODY => &self.small,
            _ => &self.large,
        }
    }

    /// A turn for a body of `length` bytes, if known, waiting for it no longer than the slots
    /// say; none when it did not come in time.
    pub async fn wait_for(&self, length: Option<u64>) -> Option<OwnedSemaphorePermit> {
        let slots = self.for_length(length).clone();
        tokio::time::timeout(self.wait, slots.acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
    }

    /// A turn for a body of `length` bytes, if one is free now.
    pub fn now(&self, length: Option<u64>) -> Option<OwnedSemaphorePermit> {
        self.for_length(length).clone().try_acquire_owned().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGES: &[u8] = br#"{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}"#;

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn zstd(bytes: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(bytes, ruzstd::encoding::CompressionLevel::Fastest)
    }

    #[test]
    fn codings_are_told_by_content_encoding() {
        let of = |values: &[&str]| {
            let mut headers = http::HeaderMap::new();
            for value in values {
                headers.append(http::header::CONTENT_ENCODING, value.parse().unwrap());
            }
            Coding::of(&headers)
        };
        assert_eq!(of(&[]), Coding::Identity);
        assert_eq!(of(&["identity"]), Coding::Identity);
        assert_eq!(of(&["gzip"]), Coding::Gzip);
        assert_eq!(of(&["X-Gzip"]), Coding::Gzip);
        assert_eq!(of(&["zstd"]), Coding::Zstd);
        assert_eq!(of(&["br"]), Coding::Other("br".into()));
        assert_eq!(of(&["gzip, zstd"]), Coding::Other("gzip, zstd".into()));
        assert_eq!(of(&["gzip", "gzip"]), Coding::Other("gzip, gzip".into()));
    }

    #[test]
    fn bodies_are_judged_however_they_are_coded() {
        for (coding, body) in [
            (Coding::Identity, MESSAGES.to_vec()),
            (Coding::Gzip, gzip(MESSAGES)),
            (Coding::Zstd, zstd(MESSAGES)),
        ] {
            let judged = judge(BodyKind::AnthropicMessages, &coding, &body, 1 << 20).unwrap();
            assert!(judged.finding.is_some(), "{coding:?}");
            assert_eq!(judged.tools.to_string(), "web_fetch_20250910");
        }
        assert_eq!(
            judge(
                BodyKind::AnthropicMessages,
                &Coding::Other("br".into()),
                MESSAGES,
                1 << 20
            ),
            Err(Unreadable::Coding("br".into()))
        );
    }

    #[test]
    fn the_limit_holds_before_and_after_decompression() {
        let limit = MESSAGES.len() as u64;
        assert!(
            judge(
                BodyKind::AnthropicMessages,
                &Coding::Identity,
                MESSAGES,
                limit
            )
            .is_ok()
        );
        assert_eq!(
            judge(
                BodyKind::AnthropicMessages,
                &Coding::Identity,
                MESSAGES,
                limit - 1
            ),
            Err(Unreadable::TooLarge(limit - 1))
        );
        // A small body that decompresses into a large one is read up to the limit alone.
        let padded = format!(
            r#"{{"messages":[],"pad":"{}"}}"#,
            "a".repeat(10 * 1024 * 1024)
        );
        for (coding, body) in [
            (Coding::Gzip, gzip(padded.as_bytes())),
            (Coding::Zstd, zstd(padded.as_bytes())),
        ] {
            assert!(body.len() < 1024 * 1024, "{coding:?}");
            assert_eq!(
                judge(BodyKind::AnthropicMessages, &coding, &body, 1024 * 1024),
                Err(Unreadable::TooLarge(1024 * 1024)),
                "{coding:?}"
            );
            assert!(
                judge(
                    BodyKind::AnthropicMessages,
                    &coding,
                    &body,
                    padded.len() as u64
                )
                .is_ok(),
                "{coding:?}"
            );
        }
    }

    #[test]
    fn every_zstd_frame_is_read() {
        // A harmless frame first, a skippable one, then the tool: all of it is the body.
        let (start, end) = MESSAGES.split_at(40);
        let mut body = zstd(start);
        body.extend_from_slice(&0x184D_2A50_u32.to_le_bytes());
        body.extend_from_slice(&3_u32.to_le_bytes());
        body.extend_from_slice(b"xyz");
        body.extend_from_slice(&zstd(end));
        let judged = judge(BodyKind::AnthropicMessages, &Coding::Zstd, &body, 1 << 20).unwrap();
        assert_eq!(judged.tools.to_string(), "web_fetch_20250910");
        assert!(judged.finding.is_some());
        // A skippable frame that says it is longer than what is left is no body.
        let mut cut = zstd(MESSAGES);
        cut.extend_from_slice(&0x184D_2A50_u32.to_le_bytes());
        cut.extend_from_slice(&100_u32.to_le_bytes());
        assert!(matches!(
            judge(BodyKind::AnthropicMessages, &Coding::Zstd, &cut, 1 << 20),
            Err(Unreadable::NotJson(_))
        ));
    }

    #[test]
    fn what_is_not_json_is_unreadable() {
        for body in [
            &b"{"[..],
            b"not json",
            br#"{"messages":[]} trailing"#,
            br#"{"tools":[],"tools":[]}"#,
        ] {
            assert!(
                matches!(
                    judge(
                        BodyKind::AnthropicMessages,
                        &Coding::Identity,
                        body,
                        1 << 20
                    ),
                    Err(Unreadable::NotJson(_))
                ),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        assert!(matches!(
            judge(
                BodyKind::AnthropicMessages,
                &Coding::Gzip,
                b"not gzip",
                1 << 20
            ),
            Err(Unreadable::NotJson(_))
        ));
    }

    #[test]
    fn every_pattern_of_the_tables_is_valid() {
        for table in [openai::TABLES, anthropic::TABLES] {
            for entries in table {
                for (_, pattern, _) in *entries {
                    assert!(
                        pattern.parse::<mondenkind_core::PathPattern>().is_ok(),
                        "{pattern}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn bodies_take_turns_by_their_size() {
        let slots = BodySlots::new(2, 1, Duration::from_millis(20));
        let small = [slots.now(Some(10)), slots.now(Some(SMALL_BODY))];
        assert!(small.iter().all(Option::is_some));
        assert!(slots.now(Some(10)).is_none());
        // A large one, and one of unknown length, wait as large ones, whatever the small do.
        let large = slots.now(Some(SMALL_BODY + 1));
        assert!(large.is_some());
        assert!(slots.now(None).is_none());
        assert!(slots.wait_for(None).await.is_none());
        drop(large);
        assert!(slots.wait_for(None).await.is_some());
    }
}
