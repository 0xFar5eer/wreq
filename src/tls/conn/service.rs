use std::{
    fmt::Debug,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use http::{Uri, uri::Scheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_boring2::{SslStream, SslStreamBuilder};
use tower::Service;

use super::{TlsBytes, wire_bytes_index, EstablishedConn, HttpsConnector, MaybeHttpsStream};
use crate::{
    core::client::{ConnectRequest, connect::Connection},
    error::BoxError,
};
use std::sync::Arc;

type BoxFuture<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

/// A wrapper around a TCP stream that counts wire-level bytes (including TLS handshake and encrypted data).
/// This wrapper implements AsyncRead/AsyncWrite and delegates to the inner stream while tracking all bytes.
pub struct WireBytesCounter<T> {
    inner: T,
    bytes: Arc<TlsBytes>,
}

impl<T> WireBytesCounter<T> {
    fn new(inner: T, bytes: Arc<TlsBytes>) -> Self {
        Self { inner, bytes }
    }
    
    /// Get a reference to the inner stream
    pub fn get_ref(&self) -> &T {
        &self.inner
    }
    
    /// Get a mutable reference to the inner stream
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WireBytesCounter<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        
        if let Poll::Ready(Ok(())) = &result {
            let after = buf.filled().len();
            let bytes_read = after.saturating_sub(before);
            if bytes_read > 0 {
                self.bytes.add_recv(bytes_read as u64);
            }
        }
        
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WireBytesCounter<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        
        if let Poll::Ready(Ok(bytes_written)) = &result {
            if *bytes_written > 0 {
                self.bytes.add_sent(*bytes_written as u64);
            }
        }
        
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<T: Connection> Connection for WireBytesCounter<T> {
    fn connected(&self) -> crate::core::client::connect::Connected {
        self.inner.connected()
    }
}

impl<T: Debug> Debug for WireBytesCounter<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireBytesCounter")
            .field("inner", &self.inner)
            .field("bytes_recv", &self.bytes.recv())
            .field("bytes_sent", &self.bytes.sent())
            .finish()
    }
}

// Delegate set_nodelay to TcpStream
impl WireBytesCounter<tokio::net::TcpStream> {
    /// Sets the TCP_NODELAY option on the underlying TCP stream.
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.set_nodelay(nodelay)
    }
}

impl<T, S> Service<Uri> for HttpsConnector<S>
where
    S: Service<Uri, Response = T> + Send,
    S::Error: Into<BoxError>,
    S::Future: Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Connection + Unpin + Debug + Sync + Send + 'static,
{
    type Response = MaybeHttpsStream<T>;
    type Error = BoxError;
    type Future = BoxFuture<Self::Response, Self::Error>;

    #[inline]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connect = self.http.call(uri.clone());
        let inner = self.inner.clone();

        let f = async move {
            let conn = connect.await.map_err(Into::into)?;

            // Early return if it is not a tls scheme
            if uri.scheme() != Some(&Scheme::HTTPS) {
                return Ok(MaybeHttpsStream::Http(conn));
            }

            let ssl = inner.setup_ssl(uri)?;
            let stream = SslStreamBuilder::new(ssl, conn)
                .connect()
                .await
                .map(MaybeHttpsStream::Https)?;

            Ok(stream)
        };

        Box::pin(f)
    }
}

impl<T, S> Service<ConnectRequest> for HttpsConnector<S>
where
    S: Service<Uri, Response = T> + Send,
    S::Error: Into<BoxError>,
    S::Future: Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Connection + Unpin + Debug + Sync + Send + 'static,
{
    type Response = MaybeHttpsStream<WireBytesCounter<T>>;
    type Error = BoxError;
    type Future = BoxFuture<Self::Response, Self::Error>;

    #[inline]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, req: ConnectRequest) -> Self::Future {
        let uri = req.uri().clone();
        let connect = self.http.call(uri.clone());
        let inner = self.inner.clone();

        let f = async move {
            let conn = connect.await.map_err(Into::into)?;

            // Early return if it is not a tls scheme
            if uri.scheme() != Some(&Scheme::HTTPS) {
                // For HTTP, wrap in a dummy counter (won't be used but maintains type consistency)
                let wire_bytes = Arc::new(TlsBytes::new());
                let wrapped_conn = WireBytesCounter::new(conn, wire_bytes);
                return Ok(MaybeHttpsStream::Http(wrapped_conn));
            }

            // Create wire-level byte counter
            let wire_bytes = Arc::new(TlsBytes::new());
            
            let mut ssl = inner.setup_ssl2(req)?;
            
            // Store wire_bytes in SSL ex_data for later retrieval
            if let Ok(idx) = wire_bytes_index() {
                let _ = ssl.set_ex_data(idx, wire_bytes.clone());
            }

            // Wrap the TCP stream with the byte counter BEFORE passing it to SslStreamBuilder.
            // This ensures we track all wire-level bytes including the TLS handshake.
            let wrapped_conn = WireBytesCounter::new(conn, wire_bytes);

            let stream = SslStreamBuilder::new(ssl, wrapped_conn)
                .connect()
                .await
                .map(MaybeHttpsStream::Https)?;

            Ok(stream)
        };

        Box::pin(f)
    }
}

impl<T, S, IO> Service<EstablishedConn<IO>> for HttpsConnector<S>
where
    S: Service<Uri, Response = T> + Send + Clone + 'static,
    S::Error: Into<BoxError>,
    S::Future: Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Connection + Unpin + Debug + Sync + Send + 'static,
    IO: AsyncRead + AsyncWrite + Unpin + Send + Sync + Debug + 'static,
{
    type Response = SslStream<WireBytesCounter<IO>>;
    type Error = BoxError;
    type Future = BoxFuture<Self::Response, Self::Error>;

    #[inline]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, conn: EstablishedConn<IO>) -> Self::Future {
        let inner = self.inner.clone();
        let fut = async move {
            // Create wire-level byte counter
            let wire_bytes = Arc::new(TlsBytes::new());
            
            let mut ssl = inner.setup_ssl2(conn.req)?;
            
            // Store wire_bytes in SSL ex_data for later retrieval
            if let Ok(idx) = wire_bytes_index() {
                let _ = ssl.set_ex_data(idx, wire_bytes.clone());
            }
            
            // Wrap the stream with the byte counter BEFORE passing it to SslStreamBuilder.
            // This ensures we track all wire-level bytes including the TLS handshake.
            let wrapped_conn = WireBytesCounter::new(conn.inner, wire_bytes);
            
            let stream = SslStreamBuilder::new(ssl, wrapped_conn).connect().await?;

            Ok(stream)
        };

        Box::pin(fut)
    }
}
