use std::io;
use crate::stream::Stream;
use crate::*;
use std::io::Write;
#[cfg(feature = "async")]
use std::pin::Pin;
#[cfg(feature = "async")]
use std::task::{Context, Poll};
#[cfg(feature = "async")]
use tokio::io::AsyncWrite;

#[must_use = "do nothing unless `.wait()/.await`"]
pub struct BufWriting<'a, S> {
    pub(crate) stream: &'a mut S,
    pub(crate) buf: &'a mut Writer,
    #[cfg(feature = "async")]
    pub(crate) timeout: &'a mut Timeout,
    #[cfg(feature = "async")]
    pub(crate) timeout_reset: bool,
}

impl<'a, S: Write> BufWriting<'a, S> {
    pub(crate) fn wait(self) -> io::Result<()> {
        while !self.buf.is_empty() {
            let len = self.stream.write(self.buf.filled())?;
            self.buf.used_empty(len);
        }
        self.buf.reset();
        Ok(())
    }
}
#[cfg(feature = "async")]
impl<'a, S: AsyncWrite + Unpin> Future for BufWriting<'a, S> {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let writer = self.get_mut();
        if !writer.timeout_reset {
            writer.timeout.reset_write();
            writer.timeout_reset = true;
        }
        while !writer.buf.is_empty() {
            match Pin::new(&mut writer.stream).poll_write(cx, writer.buf.filled())? {
                Poll::Ready(wrote) => {
                    writer.timeout.reset_write();
                    if wrote == 0 { return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())); }
                    if writer.buf.used_empty(wrote) { break; }
                }
                Poll::Pending => {
                    writer.timeout.write_timeout(cx)?;
                    return Poll::Pending;
                }
            }
        }
        writer.buf.reset();
        Poll::Ready(Ok(()))
    }
}

#[must_use = "do nothing unless `.wait()/.await`"]
pub struct StreamWrite<'a> {
    pub(crate) stream: &'a mut Stream,
    pub(crate) buf: &'a mut Writer,
}

impl<'a> StreamWrite<'a> {
    pub fn wait(self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let stream: &mut dyn Write = match self.stream {
                Stream::NonConnection => return Err(io::ErrorKind::NotConnected.into()),
                Stream::SyncHttp(stream) => stream,
                Stream::SyncHttps(stream) => stream,
                #[cfg(feature = "async")]
                _ => unreachable!(),
            };
            stream.write_all(self.buf.filled())?;
        }
        self.buf.reset();
        Ok(())
    }
}

#[cfg(feature = "async")]
impl<'a> Future for StreamWrite<'a> {
    type Output = io::Result<()>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let writer = self.get_mut();
        if !writer.buf.is_empty() {
            let stream: &mut (dyn AsyncWrite + Unpin) = match writer.stream {
                Stream::NonConnection => return Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
                Stream::AsyncHttps(stream) => stream,
                Stream::AsyncHttp(stream) => stream,
                _ => unreachable!(),
            };
            loop {
                match Pin::new(&mut *stream).poll_write(cx, writer.buf.filled())? {
                    Poll::Ready(len) => {
                        if len == 0 { return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())); }
                        if writer.buf.used_empty(len) { break; }
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        writer.buf.reset();
        Poll::Ready(Ok(()))
    }
}


#[must_use = "do nothing unless `.wait()/.await`"]
pub struct StreamShutdown<'a> {
    pub(crate) stream: &'a mut Stream,
}

impl<'a> StreamShutdown<'a> {
    pub fn wait(self) -> io::Result<()> {
        match self.stream {
            Stream::NonConnection => Err(io::ErrorKind::NotConnected.into()),
            Stream::SyncHttp(stream) => stream.shutdown(),
            Stream::SyncHttps(stream) => stream.shutdown(),
            #[cfg(feature = "async")]
            _ => unreachable!(),
        }
    }
}

#[cfg(feature = "async")]
impl<'a> Future for StreamShutdown<'a> {
    type Output = io::Result<()>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let reader = self.get_mut();
        let stream: &mut (dyn AsyncWrite + Unpin) = match reader.stream {
            Stream::NonConnection => return Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Stream::AsyncHttp(stream) => stream,
            Stream::AsyncHttps(stream) => stream,
            _ => unreachable!(),
        };
        if Pin::new(stream).poll_shutdown(cx)?.is_pending() {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}
