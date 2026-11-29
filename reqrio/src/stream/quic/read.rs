use crate::*;
use std::ops::Range;
#[cfg(feature = "async")]
use std::pin::Pin;
#[cfg(feature = "async")]
use std::task::{Context, Poll};
#[cfg(feature = "async")]
use tokio::io::ReadBuf;

#[must_use = "do nothing unless `.wait()/.await`"]
pub struct QUICPacketRead<'a, S> {
    pub(crate) stream: &'a mut QUICStream<S>,
}

impl<'a> QUICPacketRead<'a, std::net::UdpSocket> {
    pub fn wait(self) -> HlsResult<Range<usize>> {
        if self.stream.packet_offsets.is_empty() { self.stream.udp_read_buffer.reset(); }
        let pos = self.stream.packet_offsets.iter().position(|&(typ, _)| typ <= self.stream.current);
        match pos {
            Some(pos) => Ok(self.stream.packet_offsets.remove(pos).1),
            None => loop {
                let start = self.stream.udp_read_buffer.end();
                let unfilled = self.stream.udp_read_buffer.unfilled();
                let len = self.stream.socket.recv(unfilled)?;
                let off = start..start + len;
                let flag = QUICFlag::from_raw(unfilled[0]);
                self.stream.udp_read_buffer.add_len(len);
                #[cfg(all(debug_assertions, feature = "log"))]
                trace!("read flag={:?}; cur={:?}; {}", flag.packet_type(), self.stream.current, flag.packet_type() > self.stream.current);
                if flag.packet_type() > self.stream.current {
                    self.stream.packet_offsets.push((flag.packet_type(), off));
                    continue;
                }
                break Ok(off);
            }
        }
    }
}

#[cfg(feature = "async")]
impl<'a> Future for QUICPacketRead<'a, tokio::net::UdpSocket> {
    type Output = HlsResult<Range<usize>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let reader = self.get_mut();
        if reader.stream.packet_offsets.is_empty() { reader.stream.udp_read_buffer.reset(); }
        let pos = reader.stream.packet_offsets.iter().position(|&(typ, _)| typ <= reader.stream.current);
        match pos {
            Some(pos) => Poll::Ready(Ok(reader.stream.packet_offsets.remove(pos).1)),
            None => loop {
                let start = reader.stream.udp_read_buffer.end();
                let mut buf = ReadBuf::new(reader.stream.udp_read_buffer.unfilled());
                match Pin::new(&mut reader.stream.socket).poll_recv(cx, &mut buf)? {
                    Poll::Pending => {
                        reader.stream.timeout.read_timeout(cx)?;
                        return Poll::Pending;
                    }
                    Poll::Ready(_) => {
                        reader.stream.timeout.reset_read();
                        let len = buf.filled().len();
                        let off = start..start + len;
                        let flag = QUICFlag::from_raw(buf.filled()[0]);
                        reader.stream.udp_read_buffer.add_len(len);
                        #[cfg(all(debug_assertions, feature = "log"))]
                        trace!("read flag={:?}; cur={:?}; {}", flag.packet_type(), reader.stream.current, flag.packet_type() > reader.stream.current);
                        if flag.packet_type() > reader.stream.current {
                            reader.stream.packet_offsets.push((flag.packet_type(), off));
                            continue;
                        }
                        break Poll::Ready(Ok(off));
                    }
                }
            }
        }
    }
}
