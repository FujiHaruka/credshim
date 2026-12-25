use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

struct Counted<'a, R> {
    inner: R,
    bytes: &'a AtomicU64,
}

impl<R: AsyncRead + Unpin> AsyncRead for Counted<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let read = (buf.filled().len() - before) as u64;
        self.bytes.fetch_add(read, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

pub(crate) async fn relay<A, B>(a: A, b: B, idle_after_half_close: Duration) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite,
    B: AsyncRead + AsyncWrite,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let bytes = AtomicU64::new(0);
    let a_to_b = forward(&mut a_read, &mut b_write, &bytes);
    let b_to_a = forward(&mut b_read, &mut a_write, &bytes);
    tokio::pin!(a_to_b, b_to_a);
    tokio::select! {
        done = &mut a_to_b => {
            done?;
            drain(b_to_a, idle_after_half_close, &bytes).await
        }
        done = &mut b_to_a => {
            done?;
            drain(a_to_b, idle_after_half_close, &bytes).await
        }
    }
}

async fn forward<R, W>(from: &mut R, to: &mut W, bytes: &AtomicU64) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tokio::io::copy(&mut Counted { inner: from, bytes }, to).await?;
    to.shutdown().await
}

async fn drain<F>(mut rest: Pin<&mut F>, idle: Duration, bytes: &AtomicU64) -> io::Result<()>
where
    F: Future<Output = io::Result<()>>,
{
    loop {
        let before = bytes.load(Ordering::Relaxed);
        if let Ok(done) = tokio::time::timeout(idle, rest.as_mut()).await {
            return done;
        }
        if bytes.load(Ordering::Relaxed) == before {
            return Ok(());
        }
    }
}
