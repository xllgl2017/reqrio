use crate::*;
use reqtls::quic::QUICError;
use std::io;
use std::io::ErrorKind;
use std::ops::Range;
#[cfg(feature = "async")]
use std::pin::Pin;
#[cfg(feature = "async")]
use std::task::{Context, Poll};
use std::time::Instant;
#[cfg(feature = "async")]
use tokio::io::ReadBuf;

#[must_use = "do nothing unless `.wait()/.await`"]
pub struct QUICPacketRead<'a, S> {
    pub(crate) stream: &'a mut QUICStream<S>,
    pub(crate) read_at: Instant,
    #[cfg(feature = "async")]
    pub(crate) read_timeout: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<'a> QUICPacketRead<'a, std::net::UdpSocket> {
    fn send_lost_packet(&mut self) -> Result<(), QUICError> {
        // println!("send lost packet: rtt={:?}; len={}; seq={}", self.stream.detect_time.loss_delay, self.stream.lost_packets.len(), self.stream.conn.seq);
        if let Some(ack) = self.stream.build_ack(false) {
            self.stream.write_packet(ack, QUICFlag::new(self.stream.current), true).wait()?;
        }
        while !self.stream.lost_packets.is_empty() {
            let packet = self.stream.lost_packets.remove(0);
            self.stream.send(packet.buffer, packet.flag, false)?;
        }
        Ok(())
    }
    fn recv(&mut self) -> Result<usize, QUICError> {
        self.send_lost_packet()?;
        self.stream.socket.set_read_timeout(Some(self.stream.detect_time.loss_delay))?;
        loop {
            let unfilled = self.stream.udp_read_buffer.unfilled();
            match self.stream.socket.recv(unfilled) {
                Ok(len) => {
                    self.stream.udp_read_buffer.add_len(len);
                    return Ok(len);
                }
                Err(e) => match e.kind() {
                    ErrorKind::TimedOut => {
                        if self.read_at.elapsed() >= self.stream.detect_time.timeout.read() {
                            return Err(io::Error::from(ErrorKind::TimedOut).into());
                        }
                        self.stream.check_packet_lost(self.stream.conn.seq);
                        self.send_lost_packet()?;
                        continue;
                    }
                    _ => return Err(e.into()),
                }
            }
        }
    }


    pub fn wait(mut self) -> HlsResult<Range<usize>> {
        if self.stream.packet_offsets.is_empty() { self.stream.udp_read_buffer.reset(); }
        let pos = self.stream.packet_offsets.iter().position(|&(typ, _)| typ <= self.stream.current);
        match pos {
            Some(pos) => Ok(self.stream.packet_offsets.remove(pos).1),
            None => loop {
                let start = self.stream.udp_read_buffer.end();
                let len = self.recv()?;
                let off = start..start + len;
                let flag = QUICFlag::from_raw(self.stream.udp_read_buffer.filled()[start]);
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
impl<'a> QUICPacketRead<'a, tokio::net::UdpSocket> {
    fn send_lost_packet(&mut self, cx: &mut Context) -> Poll<Result<(), QUICError>> {
        // println!("send lost packet: rtt={:?}; len={}; seq={}", self.stream.detect_time.loss_delay, self.stream.lost_packets.len(), self.stream.conn.seq);
        if !self.stream.udp_write_buffer.is_empty() && self.stream.poll_flush(cx)?.is_pending() {
            return Poll::Pending;
        }

        while !self.stream.lost_packets.is_empty() {
            let packet = self.stream.lost_packets.remove(0);
            self.stream.make_message(packet.buffer, packet.flag, false)?;
            if self.stream.poll_flush(cx)?.is_pending() { return Poll::Pending; }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "async")]
impl<'a> Future for QUICPacketRead<'a, tokio::net::UdpSocket> {
    type Output = HlsResult<Range<usize>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let reader = self.get_mut();
        if reader.read_timeout.is_none() {
            reader.read_timeout = Some(Box::pin(tokio::time::sleep(reader.stream.detect_time.loss_delay)));
        }
        if reader.send_lost_packet(cx)?.is_pending() { return Poll::Pending; }
        if reader.stream.packet_offsets.is_empty() { reader.stream.udp_read_buffer.reset(); }
        let pos = reader.stream.packet_offsets.iter().position(|&(typ, _)| typ <= reader.stream.current);
        match pos {
            Some(pos) => Poll::Ready(Ok(reader.stream.packet_offsets.remove(pos).1)),
            None => loop {
                let start = reader.stream.udp_read_buffer.end();
                let mut buf = ReadBuf::new(reader.stream.udp_read_buffer.unfilled());
                match Pin::new(&mut reader.stream.socket).poll_recv(cx, &mut buf)? {
                    Poll::Pending => {
                        if reader.read_at.elapsed() > reader.stream.detect_time.timeout.read() {
                            return Poll::Ready(Err(TimeError::ReadTimeout.into()));
                        }
                        if let Some(timeout) = reader.read_timeout.as_mut() && timeout.as_mut().poll(cx).is_ready() {
                            let mut read_timeout = Box::pin(tokio::time::sleep(reader.stream.detect_time.loss_delay));
                            reader.stream.check_packet_lost(reader.stream.conn.seq);
                            let ret = read_timeout.as_mut().poll(cx);
                            reader.read_timeout = Some(read_timeout);
                            debug_assert!(ret.is_pending());
                            if reader.send_lost_packet(cx)?.is_pending() { return Poll::Pending; }
                            return Poll::Pending;
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(_) => {
                        reader.stream.detect_time.timeout.reset_read();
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
