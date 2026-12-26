use crate::*;
use reqtls::quic::QUICError;
use std::io::ErrorKind;
#[cfg(feature = "async")]
use std::pin::Pin;
#[cfg(feature = "async")]
use std::task::{Context, Poll};
use std::time::Instant;
use std::io;
#[cfg(feature = "async")]
use tokio::io::ReadBuf;

#[must_use = "do nothing unless `.wait()/.await`"]
pub struct QUICPacketRead<'a, S> {
    pub(crate) stream: &'a mut QUICStream<S>,
    pub(crate) read_at: Instant,
    #[cfg(feature = "async")]
    pub(crate) read_timeout: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<'a, S> QUICPacketRead<'a, S> {
    fn get_packet(&mut self) -> Option<Buffer> {
        for (&typ, bufs) in self.stream.udp_read_packets.iter_mut() {
            if typ <= self.stream.current && !bufs.is_empty() {
                return Some(bufs.remove(0));
            }
        }
        None
    }

    fn check_packet(&mut self, buffer: Buffer) -> Option<Buffer> {
        let flag = QUICFlag::from_raw(buffer.filled()[0]);
        #[cfg(all(debug_assertions, feature = "log"))]
        trace!("read flag={:?}; cur={:?}; {}", flag.packet_type(), self.stream.current, flag.packet_type() > self.stream.current);
        if flag.packet_type() > self.stream.current {
            let bufs = self.stream.udp_read_packets.entry(flag.packet_type()).or_insert_with(|| {
                Vec::with_capacity(5)
            });
            bufs.push(buffer);
            return None;
        }
        Some(buffer)
    }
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
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, QUICError> {
        self.send_lost_packet()?;
        self.stream.socket.set_read_timeout(Some(self.stream.detect_time.loss_delay))?;
        loop {
            match self.stream.socket.recv(buf) {
                Ok(len) => return Ok(len),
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


    pub fn wait(mut self) -> HlsResult<Buffer> {
        if let Some(packet) = self.get_packet() { return Ok(packet); }
        loop {
            let mut buffer = self.stream.alloc_buffer();
            let len = self.recv(buffer.unfilled())?;
            buffer.add_len(len);
            if let Some(packet) = self.check_packet(buffer) { return Ok(packet); }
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
    type Output = HlsResult<Buffer>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let reader = self.get_mut();
        if reader.read_timeout.is_none() {
            reader.read_timeout = Some(Box::pin(tokio::time::sleep(reader.stream.detect_time.loss_delay)));
        }
        if reader.send_lost_packet(cx)?.is_pending() { return Poll::Pending; }
        if let Some(packet) = reader.get_packet() { return Poll::Ready(Ok(packet)); }
        loop {
            let mut buffer = reader.stream.alloc_buffer();
            let mut buf = ReadBuf::new(buffer.unfilled());
            match Pin::new(&mut reader.stream.socket).poll_recv(cx, &mut buf)? {
                Poll::Pending => {
                    reader.stream.idle_buffer.push(buffer);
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
                    buffer.add_len(len);
                    if let Some(packet) = reader.check_packet(buffer) { return Poll::Ready(Ok(packet)); }
                }
            }
        }
    }
}
