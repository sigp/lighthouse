use super::Protocol;
use eth_telemetry::bandwidth::{Direction, IoBytes, RpcIo};
use futures::{AsyncRead, AsyncWrite, ready};
use std::{
    io::{self, IoSlice, IoSliceMut},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

#[cfg(test)]
#[path = "bandwidth_tests.rs"]
mod tests;

/// Counts bytes accepted by the negotiated stream underneath the framing buffers.
pub struct CountingStream<T> {
    inner: T,
    bytes: Option<Arc<IoBytes>>,
}

impl<T> CountingStream<T> {
    pub(super) fn new(inner: T, counters: Option<&RpcIo>, protocol: Protocol) -> Self {
        Self {
            inner,
            bytes: counters.and_then(|counters| counters.method(protocol as usize)),
        }
    }

    pub(crate) fn from_bytes(inner: T, bytes: Arc<IoBytes>) -> Self {
        Self {
            inner,
            bytes: Some(bytes),
        }
    }

    fn count(&self, direction: Direction, bytes: usize) {
        if let Some(counters) = &self.bytes {
            counters.add(direction, bytes);
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for CountingStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.count(Direction::Rx, bytes);
        Poll::Ready(Ok(bytes))
    }

    fn poll_read_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(Pin::new(&mut self.inner).poll_read_vectored(cx, bufs))?;
        self.count(Direction::Rx, bytes);
        Poll::Ready(Ok(bytes))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountingStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.count(Direction::Tx, bytes);
        Poll::Ready(Ok(bytes))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        self.count(Direction::Tx, bytes);
        Poll::Ready(Ok(bytes))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}
