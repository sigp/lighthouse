//! Pass a QUIC acknowledgment future through the synchronous poll_flush call stack.
//! The handler polls the future independently after the flush scope ends.
use std::{cell::RefCell, io};

use futures::future::BoxFuture;

/// Resolves when the bytes written through the captured stream offset are acknowledged.
pub type Completion = BoxFuture<'static, io::Result<()>>;

thread_local! {
    static CAPTURE: RefCell<Option<Option<Completion>>> = const { RefCell::new(None) };
}

/// Captures an optional transport acknowledgement from one flush. The scope never crosses
/// an await; the future returned by the transport can be polled independently.
pub fn capture<T>(flush: impl FnOnce() -> T) -> (T, Option<Completion>) {
    struct Restore(Option<Option<Completion>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CAPTURE.with(|capture| {
                capture.replace(self.0.take());
            });
        }
    }

    let _restore = Restore(CAPTURE.with(|capture| capture.replace(Some(None))));
    let result = flush();
    let completion = CAPTURE.with(|capture| capture.borrow_mut().take().flatten());
    (result, completion)
}

/// Supplies the acknowledgement future if the caller requested one.
pub fn provide(completion: impl FnOnce() -> Completion) {
    CAPTURE.with(|capture| {
        if let Some(slot) = capture.borrow_mut().as_mut()
            && slot.is_none()
        {
            *slot = Some(completion());
        }
    });
}
