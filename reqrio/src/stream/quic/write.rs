use super::QUICStream;
use crate::error::HlsResult;
use crate::*;
#[cfg(feature = "async")]
use std::pin::Pin;
#[cfg(feature = "async")]
use std::task::{Context, Poll};

#[must_use = "do nothing unless `.wait()/.await`"]
pub struct QUICPacketWrite<'a, S> {
    pub(crate) buffer: Option<Buffer>,
    pub(crate) flag: QUICFlag,
    pub(crate) stream: &'a mut QUICStream<S>,
}

impl<'a> QUICPacketWrite<'a, std::net::UdpSocket> {
    pub fn wait(self) -> HlsResult<()> {
        if let Some(buffer) = self.buffer {
            self.stream.send(buffer, self.flag)?;
        }

        Ok(())
    }
}

#[cfg(feature = "async")]
impl<'a> Future for QUICPacketWrite<'a, tokio::net::UdpSocket> {
    type Output = HlsResult<()>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let writing = self.get_mut();
        if let Some(buffer) = writing.buffer.take() {
            writing.stream.make_message(buffer, writing.flag)?;
        }
        if writing.stream.poll_flush(cx)?.is_pending() { return Poll::Pending; }
        Poll::Ready(Ok(()))
    }
}
