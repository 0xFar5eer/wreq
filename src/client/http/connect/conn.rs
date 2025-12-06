use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use pin_project_lite::pin_project;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_boring2::SslStream;

use super::{AsyncConnWithInfo, TlsInfoFactory};
use crate::{
    Extension,
    core::client::connect::{Connected, Connection},
    tls::{TlsInfo, conn::{MaybeHttpsStream, TlsBytes, WireBytesCounter}},
};

pin_project! {
    /// Note: the `is_proxy` member means *is plain text HTTP proxy*.
    /// This tells core whether the URI should be written in
    /// * origin-form (`GET /just/a/path HTTP/1.1`), when `is_proxy == false`, or
    /// * absolute-form (`GET http://foo.bar/and/a/path HTTP/1.1`), otherwise.
    pub struct Conn {
        #[pin]
        pub inner: Box<dyn AsyncConnWithInfo>,
        pub tls_info: bool,
        pub is_proxy: bool,
    }
}

pin_project! {
    /// A wrapper around `SslStream` that adapts it for use as a generic async connection.
    ///
    /// This type enables unified handling of plain TCP and TLS-encrypted streams by providing
    /// implementations of `Connection`, `Read`, `Write`, and `TlsInfoFactory`.
    /// It is mainly used internally to abstract over different connection types.
    pub struct TlsConn<T> {
        #[pin]
        inner: SslStream<T>,
        tls_bytes: Arc<TlsBytes>,
    }
}

// ==== impl Conn ====

impl Connection for Conn {
    fn connected(&self) -> Connected {
        let connected = self.inner.connected().proxy(self.is_proxy);

        if self.tls_info {
            if let Some(tls_info) = self.inner.tls_info() {
                connected.extra(Extension(tls_info))
            } else {
                connected
            }
        } else {
            connected
        }
    }
}

impl AsyncRead for Conn {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self.project().inner, cx, buf)
    }
}

impl AsyncWrite for Conn {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        AsyncWrite::poll_write(self.project().inner, cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        AsyncWrite::poll_write_vectored(self.project().inner, cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Result<(), io::Error>> {
        AsyncWrite::poll_flush(self.project().inner, cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Result<(), io::Error>> {
        AsyncWrite::poll_shutdown(self.project().inner, cx)
    }
}

// ==== impl TlsConn ====

impl<T> TlsConn<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// Creates a new `TlsConn` wrapping the provided `SslStream`.
    #[inline(always)]
    pub fn new(inner: SslStream<T>) -> Self {
        Self::with_counters(inner, Arc::new(TlsBytes::new()))
    }

    /// Creates a new `TlsConn` with specified byte counters.
    #[inline(always)]
    pub fn with_counters(inner: SslStream<T>, tls_bytes: Arc<TlsBytes>) -> Self {
        Self { inner, tls_bytes }
    }

    /// Returns a reference to the TLS byte counters.
    #[inline(always)]
    #[allow(dead_code)]  // Used by external consumers via Response::tls_bytes()
    pub fn tls_bytes(&self) -> &Arc<TlsBytes> {
        &self.tls_bytes
    }
}

// ===== impl TcpStream =====

impl Connection for TlsConn<TcpStream> {
    fn connected(&self) -> Connected {
        let mut connected = self.inner.get_ref().connected();
        connected = connected.extra(Extension(self.tls_bytes.clone()));
        if self.inner.ssl().selected_alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl Connection for TlsConn<MaybeHttpsStream<TcpStream>> {
    fn connected(&self) -> Connected {
        let mut connected = self.inner.get_ref().connected();
        connected = connected.extra(Extension(self.tls_bytes.clone()));
        if self.inner.ssl().selected_alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

// ===== impl UnixStream =====

#[cfg(unix)]
impl Connection for TlsConn<UnixStream> {
    fn connected(&self) -> Connected {
        let mut connected = self.inner.get_ref().connected();
        connected = connected.extra(Extension(self.tls_bytes.clone()));
        if self.inner.ssl().selected_alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

#[cfg(unix)]
impl Connection for TlsConn<MaybeHttpsStream<UnixStream>> {
    fn connected(&self) -> Connected {
        let mut connected = self.inner.get_ref().connected();
        connected = connected.extra(Extension(self.tls_bytes.clone()));
        if self.inner.ssl().selected_alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

// ===== impl WireBytesCounter<TcpStream> =====

impl Connection for TlsConn<WireBytesCounter<TcpStream>> {
    fn connected(&self) -> Connected {
        let mut connected = self.inner.get_ref().connected();
        connected = connected.extra(Extension(self.tls_bytes.clone()));
        if self.inner.ssl().selected_alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl Connection for TlsConn<WireBytesCounter<MaybeHttpsStream<TcpStream>>> {
    fn connected(&self) -> Connected {
        let mut connected = self.inner.get_ref().connected();
        connected = connected.extra(Extension(self.tls_bytes.clone()));
        if self.inner.ssl().selected_alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

#[cfg(unix)]
impl Connection for TlsConn<WireBytesCounter<UnixStream>> {
    fn connected(&self) -> Connected {
        let mut connected = self.inner.get_ref().connected();
        connected = connected.extra(Extension(self.tls_bytes.clone()));
        if self.inner.ssl().selected_alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

#[cfg(unix)]
impl Connection for TlsConn<WireBytesCounter<MaybeHttpsStream<UnixStream>>> {
    fn connected(&self) -> Connected {
        let mut connected = self.inner.get_ref().connected();
        connected = connected.extra(Extension(self.tls_bytes.clone()));
        if self.inner.ssl().selected_alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsConn<T> {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<tokio::io::Result<()>> {
        let before = buf.filled().len();
        let this = self.project();
        let result = AsyncRead::poll_read(this.inner, cx, buf);
        if result.is_ready() {
            let after = buf.filled().len();
            let read = after.saturating_sub(before) as u64;
            if read > 0 {
                this.tls_bytes.add_recv(read);
            }
        }
        result
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsConn<T> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<Result<usize, tokio::io::Error>> {
        let this = self.project();
        let result = AsyncWrite::poll_write(this.inner, cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            if written > 0 {
                this.tls_bytes.add_sent(written as u64);
            }
        }
        result
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        let this = self.project();
        let result = AsyncWrite::poll_write_vectored(this.inner, cx, bufs);
        if let Poll::Ready(Ok(written)) = result {
            if written > 0 {
                this.tls_bytes.add_sent(written as u64);
            }
        }
        result
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Result<(), tokio::io::Error>> {
        AsyncWrite::poll_flush(self.project().inner, cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Result<(), tokio::io::Error>> {
        AsyncWrite::poll_shutdown(self.project().inner, cx)
    }
}

impl<T> TlsInfoFactory for TlsConn<T>
where
    SslStream<T>: TlsInfoFactory,
{
    fn tls_info(&self) -> Option<TlsInfo> {
        self.inner.tls_info()
    }
}
