//! What ProxyBox logs, for a test to read: what is logged at `info` and above on the thread
//! that captures it, as ProxyBox writes it, without colours.
//!
//! The log is one subscriber for the whole test process, set once, and not one a test sets
//! for its own thread (`tracing::subscriber::set_default`). tracing remembers, for each place
//! that logs, whether any subscriber may want what it logs. While a thread's own subscriber
//! is the only one there is, tracing asks only the subscriber of whichever thread passes the
//! place first: another test's thread, which has none, has it remembered as wanted by nobody,
//! and the thread capturing gets nothing from there. This subscriber says of every place
//! that it may be wanted, and looks at each event as it comes.

use std::cell::RefCell;
use std::io;
use std::marker::PhantomData;
use std::sync::Once;

use tracing::subscriber::Interest;
use tracing::{Level, Metadata};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, Filter, SubscriberExt};

thread_local! {
    /// What was logged on this thread since its capture started, while one is under way.
    static CAPTURED: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// A capture of what is logged on this thread, until [`finish`](Self::finish)ed or dropped.
/// An async test stays on its thread on a runtime of one thread, as `#[tokio::test]` makes.
pub(crate) struct Capture {
    /// What it captures is its thread's: it is not sent to another.
    _here: PhantomData<*const ()>,
}

/// Starts capturing what is logged on this thread.
pub(crate) fn capture() -> Capture {
    static LOG: Once = Once::new();
    LOG.call_once(|| {
        let log = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(|| ThisThread)
                .with_filter(Capturing),
        );
        tracing::subscriber::set_global_default(log).expect("the tests set no other log");
    });
    // A place passed before the log was set was remembered as wanted by nobody: asked again.
    tracing::callsite::rebuild_interest_cache();
    CAPTURED.with(|captured| *captured.borrow_mut() = Some(Vec::new()));
    Capture { _here: PhantomData }
}

impl Capture {
    /// Stops capturing; what was logged meanwhile.
    pub(crate) fn finish(self) -> String {
        let written = CAPTURED
            .with(|captured| captured.borrow_mut().take())
            .unwrap_or_default();
        String::from_utf8(written).unwrap()
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        CAPTURED.with(|captured| captured.borrow_mut().take());
    }
}

/// Writes to this thread's capture, if one is under way.
struct ThisThread;

impl io::Write for ThisThread {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        CAPTURED.with(|captured| {
            if let Some(written) = captured.borrow_mut().as_mut() {
                written.extend_from_slice(bytes);
            }
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What is logged at `info` and above on a thread that captures. Every place may be wanted,
/// so that tracing asks at each event and remembers nothing.
struct Capturing;

impl<S> Filter<S> for Capturing {
    fn enabled(&self, metadata: &Metadata<'_>, _: &Context<'_, S>) -> bool {
        *metadata.level() <= Level::INFO && CAPTURED.with(|captured| captured.borrow().is_some())
    }

    fn callsite_enabled(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
}
