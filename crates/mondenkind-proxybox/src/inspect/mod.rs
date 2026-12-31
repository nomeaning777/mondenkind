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

use std::cell::{Cell, RefCell};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use mondenkind_core::{DomainName, Inspector};
use serde::de::{DeserializeOwned, IgnoredAny};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

pub mod anthropic;
pub mod openai;
mod parse;

pub use parse::{ToolKinds, shown_name};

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

/// Why a body could not be judged: in words of ProxyBox's own and where in the body, never
/// what the body holds, which a parser's error would quote.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// The codings, each as [`shown_name`] shows it.
    #[error("the body is coded as {0}, which ProxyBox does not decode")]
    Coding(String),
    #[error("the body is over {0} bytes, once decompressed")]
    TooLarge(u64),
    #[error("the body could not be decompressed as {0}")]
    Undecodable(&'static str),
    #[error("the body is not UTF-8, as JSON is")]
    NotUtf8,
    #[error(
        "the body is not JSON as the API documents it: {what}, at line {line}, column {column}"
    )]
    NotJson {
        what: &'static str,
        line: usize,
        column: usize,
    },
    #[error("the inspection of the body failed")]
    Failed,
    /// It came small, and decompresses to more than [`SMALL_BODY`]: no turn for a large
    /// body was free, or came in time.
    #[error("too many large request bodies are being inspected now")]
    NoTurn,
}

impl Unreadable {
    /// The status a request refused for it gets.
    pub fn status(&self) -> http::StatusCode {
        match self {
            Unreadable::Coding(_) => http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Unreadable::TooLarge(_) => http::StatusCode::PAYLOAD_TOO_LARGE,
            Unreadable::Undecodable(_) | Unreadable::NotUtf8 | Unreadable::NotJson { .. } => {
                http::StatusCode::BAD_REQUEST
            }
            Unreadable::Failed => http::StatusCode::INTERNAL_SERVER_ERROR,
            Unreadable::NoTurn => http::StatusCode::SERVICE_UNAVAILABLE,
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
            _ => Coding::Other(
                codings
                    .iter()
                    .map(|coding| shown_name(coding, "(a coding ProxyBox does not show)"))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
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
    judge_taking_turns(kind, coding, body, limit, &mut || true)
}

/// As [`judge`]; and `larger` is asked, once, for the turn of a large body to read on with,
/// when decompressing the body would take more memory than a small body's turn is for:
/// before a zstd frame whose window is larger than [`SMALL_BODY`] is decoded, or once more
/// than that has come of decompressing it. What decompressing takes grows with what comes of
/// it (the window, up to 32 MiB, and the definitions of tools), though the body is not kept
/// whole. Without that turn ([`Unreadable::NoTurn`]) the body is not read further.
pub fn judge_taking_turns(
    kind: BodyKind,
    coding: &Coding,
    body: &[u8],
    limit: u64,
    larger: &mut dyn FnMut() -> bool,
) -> Result<Judged, Unreadable> {
    // The limit holds for the body as it came, too.
    if body.len() as u64 > limit {
        return Err(Unreadable::TooLarge(limit));
    }
    let larger = Larger::new(larger);
    let source = match coding {
        Coding::Identity => Source::Slice(body),
        Coding::Gzip => Source::Reader {
            reader: Box::new(Utf8Checked::new(Limited::new(
                flate2::read::MultiGzDecoder::new(body),
                limit,
                &larger,
            ))),
            coding: "gzip",
            limit,
        },
        Coding::Zstd => Source::Reader {
            reader: Box::new(Utf8Checked::new(Limited::new(
                ZstdFrames::new(body, &larger),
                limit,
                &larger,
            ))),
            coding: "zstd",
            limit,
        },
        Coding::Other(coding) => return Err(Unreadable::Coding(coding.clone())),
    };
    judge_with(kind, source)
}

/// Where a body is read from: whole, or decompressed as it is read.
enum Source<'a> {
    Slice(&'a [u8]),
    Reader {
        reader: Box<dyn Read + 'a>,
        coding: &'static str,
        limit: u64,
    },
}

impl Source<'_> {
    fn parse<T: DeserializeOwned>(self) -> Result<T, Unreadable> {
        match self {
            // A string that is skipped is not checked to be UTF-8 by the parser: the whole
            // body is, first (RFC 8259 §8.1). Bytes another parser would take for other
            // characters would have it read what ProxyBox did not.
            Source::Slice(bytes) => {
                let text = std::str::from_utf8(bytes).map_err(|_| Unreadable::NotUtf8)?;
                serde_json::from_str(text).map_err(not_json)
            }
            Source::Reader {
                reader,
                coding,
                limit,
            } => serde_json::from_reader(std::io::BufReader::with_capacity(64 * 1024, reader))
                .map_err(|error| {
                    if !error.is_io() {
                        return not_json(error);
                    }
                    // What the readers fail with is theirs: the decoder's, or a reader's
                    // of ProxyBox's own.
                    let error = std::io::Error::from(error);
                    match error.get_ref().and_then(|e| e.downcast_ref::<Unread>()) {
                        Some(Unread::OverTheLimit) => Unreadable::TooLarge(limit),
                        Some(Unread::NoTurn) => Unreadable::NoTurn,
                        Some(Unread::NotUtf8) => Unreadable::NotUtf8,
                        Some(Unread::Undecodable) | None => Unreadable::Undecodable(coding),
                    }
                }),
        }
    }
}

/// What a parser's error says, in words of ProxyBox's own: a parser's would quote the body.
fn not_json(error: serde_json::Error) -> Unreadable {
    let what = match error.classify() {
        serde_json::error::Category::Eof => "it ends before its JSON does",
        serde_json::error::Category::Syntax => "it is not valid JSON",
        serde_json::error::Category::Data => {
            let text = error.to_string();
            if text.starts_with("duplicate field") || text.starts_with(parse::DUPLICATE_KEY) {
                "a key comes twice in one object"
            } else {
                "a value is of another type than the API documents"
            }
        }
        serde_json::error::Category::Io => "it could not be read",
    };
    Unreadable::NotJson {
        what,
        line: error.line(),
        column: error.column(),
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

/// What the readers of ProxyBox's own fail with, told from the decoders' errors.
#[derive(Debug, thiserror::Error)]
enum Unread {
    #[error("the decompressed body is over the limit")]
    OverTheLimit,
    #[error("the decompressed body is not UTF-8")]
    NotUtf8,
    #[error("the body could not be decompressed")]
    Undecodable,
    #[error("no turn for a large body came")]
    NoTurn,
}

/// The turn of a large body for one body, asked for once, by whichever of its readers needs
/// it first.
struct Larger<'a> {
    ask: RefCell<Option<&'a mut dyn FnMut() -> bool>>,
    held: Cell<bool>,
}

impl<'a> Larger<'a> {
    fn new(ask: &'a mut dyn FnMut() -> bool) -> Self {
        Self {
            ask: RefCell::new(Some(ask)),
            held: Cell::new(false),
        }
    }

    /// Whether the turn is held: asked for the first time, and as it was answered after.
    fn take(&self) -> bool {
        if let Some(ask) = self.ask.borrow_mut().take() {
            self.held.set(ask());
        }
        self.held.get()
    }
}

/// A reader that fails once more than its limit has come through it, or when, past
/// [`SMALL_BODY`] bytes, no turn for a large body is given.
struct Limited<'a, R> {
    inner: R,
    left: u64,
    /// What has come through it.
    read: u64,
    larger: &'a Larger<'a>,
}

impl<'a, R> Limited<'a, R> {
    fn new(inner: R, limit: u64, larger: &'a Larger<'a>) -> Self {
        Self {
            inner,
            left: limit,
            read: 0,
            larger,
        }
    }
}

impl<R: Read> Read for Limited<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // One byte more than is left, to tell a body of exactly the limit from a longer one.
        let room = usize::try_from(self.left.saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let read = self.inner.read(&mut buf[..room])?;
        if read as u64 > self.left {
            return Err(std::io::Error::other(Unread::OverTheLimit));
        }
        self.left -= read as u64;
        self.read += read as u64;
        if self.read > SMALL_BODY && !self.larger.take() {
            return Err(std::io::Error::other(Unread::NoTurn));
        }
        Ok(read)
    }
}

/// A reader that fails once what came through it is not UTF-8: checked as it comes, a
/// character cut between two reads put together first.
struct Utf8Checked<R> {
    inner: R,
    /// The start of a character the last read ended in.
    cut: Vec<u8>,
}

impl<R> Utf8Checked<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            cut: Vec::with_capacity(4),
        }
    }

    fn check(&mut self, mut bytes: &[u8]) -> std::io::Result<()> {
        let not_utf8 = || std::io::Error::other(Unread::NotUtf8);
        if let Some(&first) = self.cut.first() {
            // The cut is the valid start of a character: its first byte says how long.
            let length = match first {
                0xC0..=0xDF => 2,
                0xE0..=0xEF => 3,
                _ => 4,
            };
            let taken = (length - self.cut.len()).min(bytes.len());
            self.cut.extend_from_slice(&bytes[..taken]);
            bytes = &bytes[taken..];
            if self.cut.len() < length {
                return Ok(());
            }
            std::str::from_utf8(&self.cut).map_err(|_| not_utf8())?;
            self.cut.clear();
        }
        match std::str::from_utf8(bytes) {
            Ok(_) => Ok(()),
            // Cut at the end, not wrong: the rest is to come.
            Err(error) if error.error_len().is_none() => {
                self.cut.extend_from_slice(&bytes[error.valid_up_to()..]);
                Ok(())
            }
            Err(_) => Err(not_utf8()),
        }
    }
}

impl<R: Read> Read for Utf8Checked<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        if read == 0 && !buf.is_empty() && !self.cut.is_empty() {
            return Err(std::io::Error::other(Unread::NotUtf8));
        }
        self.check(&buf[..read])?;
        Ok(read)
    }
}

/// The largest window a zstd frame may ask for: 32 MiB. Clients compress requests with far
/// smaller ones (Codex: level 3, 2 MiB); a larger one would only cost memory.
const ZSTD_MAX_WINDOW: u64 = 32 * 1024 * 1024;

/// What a zstd body decompresses to: every frame in it, one after the other, skippable frames
/// skipped, as a zstd decoder at the service reads it. Reading the first frame alone would
/// judge a body by its start, and send the rest on unjudged.
///
/// A frame whose window is larger than a small body's takes the turn of a large one before
/// it is decoded: its decoder comes to hold as much as the window, whatever comes out of it.
struct ZstdFrames<'a> {
    rest: &'a [u8],
    frame: Option<ruzstd::decoding::StreamingDecoder<&'a [u8], ruzstd::decoding::FrameDecoder>>,
    larger: &'a Larger<'a>,
}

impl<'a> ZstdFrames<'a> {
    fn new(body: &'a [u8], larger: &'a Larger<'a>) -> Self {
        Self {
            rest: body,
            frame: None,
            larger,
        }
    }
}

/// The window the zstd frame `frame` starts with asks for (RFC 8878 §3.1.1.1), read from its
/// header before anything of it is decoded. None where no frame starts: a skippable frame,
/// or what the decoder is to refuse.
fn zstd_window(frame: &[u8]) -> Option<u64> {
    let (magic, rest) = frame.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*magic) != 0xFD2F_B528 {
        return None;
    }
    let (&descriptor, rest) = rest.split_first()?;
    let single_segment = descriptor & 0x20 != 0;
    if !single_segment {
        let window = *rest.first()?;
        let base = 1u64 << (10 + u64::from(window >> 3));
        return Some(base + base / 8 * u64::from(window & 0x07));
    }
    // A single segment's window is its content, of the size the header gives after the
    // dictionary's id.
    let dictionary = [0, 1, 2, 4][usize::from(descriptor & 0x03)];
    let size = [1, 2, 4, 8][usize::from(descriptor >> 6)];
    let bytes = rest.get(dictionary..dictionary + size)?;
    let mut value = [0; 8];
    value[..size].copy_from_slice(bytes);
    let value = u64::from_le_bytes(value);
    Some(if size == 2 { value + 256 } else { value })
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
            if zstd_window(self.rest).is_some_and(|window| window > SMALL_BODY)
                && !self.larger.take()
            {
                return Err(std::io::Error::other(Unread::NoTurn));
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
                    self.rest = self
                        .rest
                        .get(skipped..)
                        .ok_or_else(|| std::io::Error::other(Unread::Undecodable))?;
                }
                Err(_) => return Err(std::io::Error::other(Unread::Undecodable)),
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
    /// How many bodies holding a small turn may wait for a large one besides: half the small
    /// turns, the others left to the bodies that need no more.
    waiting: Arc<Semaphore>,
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
            waiting: Arc::new(Semaphore::new(small / 2)),
            wait,
        }
    }

    /// Until when a request that starts waiting now may wait for its turns, together.
    pub fn deadline(&self) -> Instant {
        Instant::now() + self.wait
    }

    /// How many more bodies holding a small turn may wait for a large one now.
    #[cfg(test)]
    pub(crate) fn free_to_wait(&self) -> usize {
        self.waiting.available_permits()
    }

    /// A place among the bodies that wait for a large turn, taken as one of them would.
    #[cfg(test)]
    pub(crate) fn place_to_wait(&self) -> Option<OwnedSemaphorePermit> {
        self.waiting.clone().try_acquire_owned().ok()
    }

    /// Whether a body of `length` bytes, if known, takes a small turn.
    pub fn is_small(length: Option<u64>) -> bool {
        length.is_some_and(|length| length <= SMALL_BODY)
    }

    fn for_length(&self, length: Option<u64>) -> &Arc<Semaphore> {
        if Self::is_small(length) {
            &self.small
        } else {
            &self.large
        }
    }

    /// The turns of large bodies, for a body that came small and decompresses large.
    pub fn larger(&self) -> LargerTurns {
        LargerTurns {
            large: self.large.clone(),
            waiting: self.waiting.clone(),
        }
    }

    /// A turn for a body of `length` bytes, if known, waiting for it no longer than the slots
    /// say; none when it did not come in time.
    pub async fn wait_for(&self, length: Option<u64>) -> Option<OwnedSemaphorePermit> {
        self.wait_until(length, self.deadline()).await
    }

    /// As [`wait_for`](Self::wait_for), waiting until `deadline`.
    pub async fn wait_until(
        &self,
        length: Option<u64>,
        deadline: Instant,
    ) -> Option<OwnedSemaphorePermit> {
        let slots = self.for_length(length).clone();
        tokio::time::timeout_at(deadline, slots.acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
    }

    /// A turn for a body of `length` bytes, if one is free now.
    pub fn now(&self, length: Option<u64>) -> Option<OwnedSemaphorePermit> {
        self.for_length(length).clone().try_acquire_owned().ok()
    }
}

/// The turns of large bodies, taken from a blocking thread by a body that holds a small one.
#[derive(Clone)]
pub struct LargerTurns {
    large: Arc<Semaphore>,
    waiting: Arc<Semaphore>,
}

impl LargerTurns {
    /// A turn: one free now, or, with `until`, one waited for until then, when fewer than
    /// half the small turns wait already; none otherwise, as when none came in time. Blocks:
    /// for the blocking thread a body is judged on, within the runtime.
    pub fn take(&self, until: Option<Instant>) -> Option<OwnedSemaphorePermit> {
        if let Ok(turn) = self.large.clone().try_acquire_owned() {
            return Some(turn);
        }
        let until = until?;
        let _waiting = self.waiting.clone().try_acquire_owned().ok()?;
        let large = self.large.clone();
        tokio::runtime::Handle::current()
            .block_on(async { tokio::time::timeout_at(until, large.acquire_owned()).await })
            .ok()
            .and_then(Result::ok)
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
        assert_eq!(
            judge(BodyKind::AnthropicMessages, &Coding::Zstd, &cut, 1 << 20),
            Err(Unreadable::Undecodable("zstd"))
        );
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
                    Err(Unreadable::NotJson { .. })
                ),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        for coding in [Coding::Gzip, Coding::Zstd] {
            assert!(matches!(
                judge(
                    BodyKind::AnthropicMessages,
                    &coding,
                    b"not compressed",
                    1 << 20
                ),
                Err(Unreadable::Undecodable(_))
            ));
        }
    }

    /// Each body as it comes, gzipped, and in zstd.
    fn coded(body: &[u8]) -> [(Coding, Vec<u8>); 3] {
        [
            (Coding::Identity, body.to_vec()),
            (Coding::Gzip, gzip(body)),
            (Coding::Zstd, zstd(body)),
        ]
    }

    #[test]
    fn a_body_that_is_not_utf8_is_not_read_even_where_it_is_skipped() {
        // In text the inspector skips: the parser would not have looked.
        let mut body = br#"{"messages":[{"role":"user","content":"caf"#.to_vec();
        body.push(0xFF);
        body.extend_from_slice(br#""}],"tools":[]}"#);
        // An overlong `"`, which a lax decoder takes for one, ends the text early for it.
        let mut overlong = br#"{"messages":[{"role":"user","content":"x"#.to_vec();
        overlong.extend_from_slice(&[0xC0, 0xA2]);
        overlong.extend_from_slice(br#","tools":[{"type":"web_fetch_20250910"}],"y":""}]}"#);
        for body in [&body, &overlong] {
            for (coding, coded) in coded(body) {
                assert_eq!(
                    judge(BodyKind::AnthropicMessages, &coding, &coded, 1 << 20),
                    Err(Unreadable::NotUtf8),
                    "{coding:?}: {}",
                    String::from_utf8_lossy(body)
                );
            }
        }
        // Characters of any length go through, wherever the reads cut them.
        let text = r#"{"messages":[{"role":"user","content":"é日本語🦀"}],"tools":[]}"#;
        for (coding, coded) in coded(text.as_bytes()) {
            assert!(
                judge(BodyKind::AnthropicMessages, &coding, &coded, 1 << 20).is_ok(),
                "{coding:?}"
            );
        }
        for size in 1..=5 {
            let mut checked = Utf8Checked::new(text.as_bytes());
            let mut buf = vec![0; size];
            let mut read = Vec::new();
            loop {
                let n = checked.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                read.extend_from_slice(&buf[..n]);
            }
            assert_eq!(read, text.as_bytes());
            let mut wrong = text.as_bytes().to_vec();
            wrong.insert(42, 0x80);
            let mut checked = Utf8Checked::new(&wrong[..]);
            assert!(std::io::copy(&mut checked, &mut std::io::sink()).is_err());
        }
        // A character cut at the end is none.
        let mut checked = Utf8Checked::new(&[b'a', 0xE6, 0x97][..]);
        assert!(std::io::copy(&mut checked, &mut std::io::sink()).is_err());
        let mut cut = br#"{"messages":[]} "#.to_vec();
        cut.push(0xE3);
        for (coding, coded) in coded(&cut) {
            assert!(
                judge(BodyKind::AnthropicMessages, &coding, &coded, 1 << 20).is_err(),
                "{coding:?}"
            );
        }
    }

    #[test]
    fn a_key_twice_in_what_is_judged_is_not_read() {
        for body in [
            // In a tool's definition, as it is read whole: the service may take either.
            r#"{"tools":[{"type":"custom","type":"web_fetch_20250910"}]}"#,
            r#"{"tools":[{"type":"custom","t\u0079pe":"web_fetch_20250910"}]}"#,
            // In what is read as fields.
            r#"{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","type":"url","url":"https://x"}}]}]}"#,
            r#"{"tools":[],"t\u006fols":[{"type":"web_fetch_20250910"}]}"#,
            r#"{"thread":{"type":"create","type":"continue"}}"#,
        ] {
            for (coding, coded) in coded(body.as_bytes()) {
                let unreadable =
                    judge(BodyKind::AnthropicMessages, &coding, &coded, 1 << 20).expect_err(body);
                assert!(
                    matches!(
                        unreadable,
                        Unreadable::NotJson {
                            what: "a key comes twice in one object",
                            ..
                        }
                    ),
                    "{coding:?} {body}: {unreadable}"
                );
            }
        }
        // Twice in what is not read, it is the conversation's, and not judged.
        let skipped = r#"{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","is_error":false,"is_error":true}]}],"metadata":{"a":1,"a":2}}"#;
        for (coding, coded) in coded(skipped.as_bytes()) {
            assert!(
                judge(BodyKind::AnthropicMessages, &coding, &coded, 1 << 20).is_ok(),
                "{coding:?}"
            );
        }
    }

    #[test]
    fn what_a_body_is_not_is_said_without_its_content() {
        for body in [
            r#"{"tools":"sk-secret-value"}"#,
            r#"{"tools":[{"type":"custom"}],"system":7,"messages":"sk-secret-value"}"#,
            r#"{"messages":[{"content":[{"source":{"type":["sk-secret-value"]}}]}]}"#,
            r#"{"tools":[sk-secret-value]}"#,
            r#"{"tools":[{"sk-secret-value":1,"sk-secret-value":2}]}"#,
            r#"{"tools":["sk-secret-value""#,
        ] {
            let unreadable = judge(
                BodyKind::AnthropicMessages,
                &Coding::Identity,
                body.as_bytes(),
                1 << 20,
            )
            .expect_err(body);
            let text = unreadable.to_string();
            assert!(!text.contains("secret"), "{body}: {text}");
            assert!(text.contains("at line 1, column"), "{body}: {text}");
        }
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            "br, sk-secret value".parse().unwrap(),
        );
        assert_eq!(
            Coding::of(&headers),
            Coding::Other("br, (a coding ProxyBox does not show)".into())
        );
    }

    #[test]
    fn a_body_that_decompresses_large_asks_for_a_larger_turn_once() {
        let large = format!(
            r#"{{"messages":[{{"role":"user","content":"{}"}}],"tools":[]}}"#,
            "a".repeat(2 * 1024 * 1024)
        );
        let small = r#"{"messages":[],"tools":[]}"#;
        for (coding, coded) in coded(large.as_bytes()) {
            let mut asked = 0;
            let judged = judge_taking_turns(
                BodyKind::AnthropicMessages,
                &coding,
                &coded,
                32 << 20,
                &mut || {
                    asked += 1;
                    true
                },
            );
            assert!(judged.is_ok(), "{coding:?}");
            // As it came, a body is in memory whole already, and took its turn by its length.
            let expected = usize::from(coding != Coding::Identity);
            assert_eq!(asked, expected, "{coding:?}");
            if coding != Coding::Identity {
                assert_eq!(
                    judge_taking_turns(
                        BodyKind::AnthropicMessages,
                        &coding,
                        &coded,
                        32 << 20,
                        &mut || false
                    ),
                    Err(Unreadable::NoTurn),
                    "{coding:?}"
                );
            }
        }
        for (coding, coded) in coded(small.as_bytes()) {
            assert!(
                judge_taking_turns(
                    BodyKind::AnthropicMessages,
                    &coding,
                    &coded,
                    32 << 20,
                    &mut || panic!("asked for a small body")
                )
                .is_ok()
            );
        }
    }

    /// A zstd frame of one raw block holding `content`, whose header asks for a window of
    /// `window` (its descriptor's byte).
    fn zstd_frame(window: u8, content: &[u8]) -> Vec<u8> {
        let mut frame = 0xFD2F_B528_u32.to_le_bytes().to_vec();
        frame.extend_from_slice(&[0x00, window]);
        let block = 1 | (u32::try_from(content.len()).unwrap() << 3);
        frame.extend_from_slice(&block.to_le_bytes()[..3]);
        frame.extend_from_slice(content);
        frame
    }

    #[test]
    fn a_zstd_window_is_read_from_the_frame_header() {
        // A window descriptor: 2^(10 + exponent), and eighths of it besides.
        assert_eq!(zstd_window(&zstd_frame(0x50, b"")), Some(1 << 20));
        assert_eq!(zstd_window(&zstd_frame(0x58, b"")), Some(2 << 20));
        assert_eq!(
            zstd_window(&zstd_frame(0x53, b"")),
            Some((1 << 20) / 8 * 11)
        );
        // A single segment's: its content's size, after a dictionary's id of 1 byte.
        let mut single = 0xFD2F_B528_u32.to_le_bytes().to_vec();
        single.extend_from_slice(&[0xA1, 7]);
        single.extend_from_slice(&(3_u32 << 20).to_le_bytes());
        assert_eq!(zstd_window(&single), Some(3 << 20));
        // Of 2 bytes, 256 more than they say.
        let mut two = 0xFD2F_B528_u32.to_le_bytes().to_vec();
        two.extend_from_slice(&[0x60, 0x00, 0x01]);
        assert_eq!(zstd_window(&two), Some(256 + 256));
        // No frame, a skippable one, a header cut short.
        assert_eq!(zstd_window(b"not zstd"), None);
        assert_eq!(zstd_window(&0x184D_2A50_u32.to_le_bytes()), None);
        assert_eq!(zstd_window(&single[..7]), None);
        // What ruzstd writes is read as it reads it.
        assert!(zstd_window(&zstd(MESSAGES)).is_some());
    }

    #[test]
    fn a_zstd_frame_with_a_large_window_takes_a_large_turn_before_it_is_decoded() {
        let content = br#"{"messages":[],"tools":[]}"#;
        // A window of 8 MiB for a few bytes: the decoder would hold the window's worth before
        // it gave any out, whatever the frame holds.
        let large = zstd_frame(0x68, content);
        assert_eq!(
            judge_taking_turns(
                BodyKind::AnthropicMessages,
                &Coding::Zstd,
                &large,
                32 << 20,
                &mut || false
            ),
            Err(Unreadable::NoTurn)
        );
        // Asked once for the body, however many such frames it has.
        let (start, end) = content.split_at(10);
        let mut two = zstd_frame(0x68, start);
        two.extend_from_slice(&zstd_frame(0x68, end));
        let mut asked = 0;
        assert!(
            judge_taking_turns(
                BodyKind::AnthropicMessages,
                &Coding::Zstd,
                &two,
                32 << 20,
                &mut || {
                    asked += 1;
                    true
                }
            )
            .is_ok()
        );
        assert_eq!(asked, 1);
        // A window as large as a small body's is not asked for.
        assert!(
            judge_taking_turns(
                BodyKind::AnthropicMessages,
                &Coding::Zstd,
                &zstd_frame(0x50, content),
                32 << 20,
                &mut || panic!("asked for a window of 1 MiB")
            )
            .is_ok()
        );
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

    #[tokio::test(flavor = "multi_thread")]
    async fn half_the_small_turns_at_most_wait_for_a_large_one() {
        let slots = BodySlots::new(4, 1, Duration::from_secs(10));
        let held = slots.now(None).unwrap();
        let deadline = slots.deadline();
        let take = |until: Option<Instant>| {
            let turns = slots.larger();
            tokio::task::spawn_blocking(move || turns.take(until).is_some())
        };
        let waiting = [take(Some(deadline)), take(Some(deadline))];
        tokio::time::timeout(Duration::from_secs(5), async {
            while slots.free_to_wait() > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the two did not come to wait");
        // A third has none, at once, as one that is not to wait.
        let started = Instant::now();
        assert!(!take(Some(deadline)).await.unwrap());
        assert!(!take(None).await.unwrap());
        assert!(started.elapsed() < Duration::from_secs(1));
        // The two that wait have it in turn, once it is free.
        drop(held);
        for waited in waiting {
            assert!(waited.await.unwrap());
        }
        assert_eq!(slots.free_to_wait(), 2);
        // One whose time is up waits no more.
        let _held = slots.now(None).unwrap();
        let started = Instant::now();
        assert!(!take(Some(Instant::now())).await.unwrap());
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
