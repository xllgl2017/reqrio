mod connect;
mod write;
mod read;

use std::cmp::{max, min};
use crate::error::HlsResult;
use crate::stream::http3;
pub use connect::QUICConnect;
use crate::Timeout;
use connect::QUICConnState;
use read::QUICPacketRead;
use reqtls::quic::*;
use reqtls::*;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::Range;
#[cfg(feature = "async")]
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
pub(crate) use write::QUICPacketWrite;

#[derive(Debug, PartialEq, Eq, Hash, Copy, Clone)]
pub(crate) enum QId {
    HId,
    AId(u64),
}

pub struct SentPacket {
    sent_at: Instant,
    buffer: Buffer,
    flag: QUICFlag,
}

#[cfg_attr(debug_assertions, derive(Debug))]
pub(crate) struct Queue {
    pub(crate) bid: u64,
    pub(crate) fin: bool,
    pub(crate) offset: usize,
    pub(crate) pos: Range<usize>,
}

pub(crate) struct DetectTime {
    pub(crate) timeout: Timeout,
    pub(crate) lastest_rtt: Duration,
    pub(crate) smoothed_rtt: Duration,
    pub(crate) loss_delay: Duration,
    // Defaults to 25 ms; currently fixed here until negotiation is added later.
    pub(crate) max_ack_delay: Duration,
    pub(crate) ack_delay: Duration,
    pub(crate) min_rtt: Duration,
}

impl DetectTime {
    fn update_rtt(&mut self, ack_delay: u64, sent_at: &Instant) {
        self.lastest_rtt = sent_at.elapsed();
        self.min_rtt = min(self.lastest_rtt, self.min_rtt);
        // let ack_delay_exponent = 8; //delay*(2^ack_delay_exponent)
        let ack_delay = Duration::from_micros(ack_delay * 8);
        self.ack_delay = min(ack_delay, self.max_ack_delay);

        let adjust_rtt = match self.lastest_rtt >= self.min_rtt + self.ack_delay {
            true => self.lastest_rtt - self.ack_delay,
            false => self.lastest_rtt
        };

        self.smoothed_rtt = 7 * self.smoothed_rtt / 8 + 1 * adjust_rtt / 8;
        self.loss_delay = 9 * max(self.lastest_rtt, self.smoothed_rtt) / 8
    }
}

pub struct QUICStream<S> {
    socket: S,

    udp_read_packets: HashMap<PacketType, Vec<Buffer>>,

    tr_last_offset: usize,
    tls_read_buffer: Writer,
    udp_write_buffer: Writer,

    tls_write_buffer: Writer,
    conn: QUICConnection,
    sent_packets: HashMap<u64, SentPacket>,

    addr: SocketAddr,

    handshake_finish: bool,
    encrypted_channel: bool,
    hello_retrying: bool,
    crypto_offset: usize,

    current: PacketType,
    idle_buffer: Vec<Writer>,

    buffer_size: u64,
    task_buffer: HashMap<u64, (Writer, usize)>,
    buffer_queues: HashMap<QId, Vec<Queue>>,

    lost_packets: Vec<SentPacket>,
    detect_time: DetectTime,
}


impl<S> QUICStream<S> {
    pub fn connect(socket: S, remote_addr: SocketAddr, config: ClientConfig<'_>, timeout: Timeout) -> QUICConnect<'_, S> {
        let session = config.session.clone().unwrap_or_default();
        let key_log = config.key_log.clone();
        QUICConnect {
            state: QUICConnState::Connecting(Box::new(QUICStream {
                socket,
                udp_read_packets: HashMap::with_capacity(10),
                tr_last_offset: 0,
                tls_read_buffer: Writer::with_capacity(8192),
                udp_write_buffer: Writer::with_capacity(1500),
                tls_write_buffer: Writer::with_capacity(16438),
                conn: QUICConnection::new(session, key_log, config.verify),
                sent_packets: HashMap::with_capacity(10),
                addr: remote_addr,
                handshake_finish: false,
                encrypted_channel: false,
                hello_retrying: false,
                crypto_offset: 0,
                current: PacketType::Initial,
                idle_buffer: Vec::with_capacity(10),
                buffer_size: 0,
                task_buffer: Default::default(),
                buffer_queues: Default::default(),
                lost_packets: Vec::with_capacity(10),
                detect_time: DetectTime {
                    timeout,
                    smoothed_rtt: Duration::from_micros(509877),
                    lastest_rtt: Duration::from_micros(509877),
                    loss_delay: Duration::from_micros(509877),
                    max_ack_delay: Duration::from_millis(25),
                    ack_delay: Duration::from_millis(25),
                    min_rtt: Duration::from_millis(209877),
                },
            })),
            config: Config::Client(config),
            sent_hello: false,
            hello_len: 0,
        }
    }

    pub fn build_ack(&mut self, must: bool) -> Option<Buffer> {
        if !self.conn.recv_nums().need_ack(self.detect_time.max_ack_delay) && !must { return None; }
        let seq = self.conn.seq;
        let delay = self.conn.recv_nums().last_recv.elapsed().as_micros() / 8;
        let mut ranges = self.conn.recv_nums_mut().ranges(seq);
        let max_range = ranges.pop()?;
        ranges.reverse();
        let mut ack_range = Vec::with_capacity(ranges.len());
        let mut pre_start = max_range.start;
        for range in ranges {
            ack_range.push(AckRange {
                gap: pre_start - range.end - 2,
                range: range.end - range.start,
            });
            pre_start = range.start;
        }
        let mut buffer = self.alloc_buffer();
        QUICFrame::Ack {
            largest_acknowledged: max_range.end,
            ack_delay: delay as u64,
            ack_range_count: ack_range.len() as u64,
            first_ack_range: max_range.end - max_range.start,
            ack_range,
        }.write_to(&mut buffer).ok();
        Some(buffer)
    }

    pub fn read_next_packet(&mut self) -> QUICPacketRead<'_, S> {
        QUICPacketRead {
            #[cfg(feature = "async")]
            read_timeout: None,
            stream: self,
            read_at: Instant::now(),

        }
    }

    fn free_buffer(task_buffer: &mut HashMap<u64, (Writer, usize)>, idle_buffer: &mut Vec<Writer>, bid: u64) -> Result<(), QUICError> {
        if task_buffer[&bid].1 <= 1 {
            if let Some((buffer, _)) = task_buffer.remove(&bid) {
                idle_buffer.push(buffer)
            }
        } else if let Some((_, buf_ref)) = task_buffer.get_mut(&bid) {
            *buf_ref -= 1;
        }
        Ok(())
    }

    fn handle_packet(&mut self, mut buffer: Buffer) -> Result<(), QUICError> {
        while !buffer.is_empty() {
            let mut reader = Reader::from_slice(buffer.filled());
            let mut packet = QUICPacket::from_reader(&mut reader)?;
            if packet.flag().packet_type() > self.current {
                let bufs = self.udp_read_packets.entry(packet.flag().packet_type()).or_insert_with(||
                    Vec::with_capacity(10));
                bufs.push(buffer);
                return Ok(());
            }
            if packet.flag().packet_type() == PacketType::Initial {
                self.conn.make_initial_cipher(false)?;
            } else if packet.flag().packet_type() == PacketType::Retry {
                self.conn.retry(&packet);
                self.idle_buffer.push(buffer);
                return Err(QUICError::InitialRetry);
            }
            let mut idle_buffer = self.alloc_buffer();
            if self.conn.dcid != packet.sc_id().as_ref() && !packet.sc_id().as_ref().is_empty() {
                self.conn.dcid = packet.sc_id().to_vec();
            }
            let len = self.conn.read_message(&mut packet, &mut reader, idle_buffer.unfilled())?;
            idle_buffer.add_len(len);
            assert_eq!(packet.len(), reader.position());
            self.handle_frames(self.buffer_size + 1, idle_buffer)?;
            self.buffer_size += 1;
            let zero_len = reader.find(|&b| b != 0).unwrap_or(reader.unread_len());
            reader.read_slice(zero_len)?;
            buffer.used_empty(reader.position());
        }
        self.idle_buffer.push(buffer);
        Ok(())
    }

    fn check_packet_lost(&mut self, lastest_ack: u64) {
        let lost_nums = self.sent_packets.iter().flat_map(|(pn, packet)| {
            if *pn < lastest_ack && packet.sent_at.elapsed() > self.detect_time.loss_delay {
                Some(*pn)
            } else { None }
        }).collect::<Vec<_>>();
        for lost_num in lost_nums {
            if let Some(packet) = self.sent_packets.remove(&lost_num) {
                self.lost_packets.push(packet);
            }
        }
    }

    fn handle_ack(&mut self, largest_acknowledged: u64, first_ack_range: u64, ack_range: Vec<AckRange>, ack_delay: u64) -> Result<(), QUICError> {
        self.conn.recv_nums_mut().last_recv = Instant::now();
        #[cfg(all(debug_assertions, feature = "log"))]
        trace!("[QUIC ACK] largest={}; first={}; range={:?}",largest_acknowledged, first_ack_range, ack_range);
        let mut check_range = |range: Range<u64>| {
            for pn in range {
                self.conn.recv_nums_mut().remove(pn);
                if let Some(packet) = self.sent_packets.remove(&pn) {
                    if largest_acknowledged == pn {
                        self.detect_time.update_rtt(ack_delay, &packet.sent_at)
                    }
                    self.idle_buffer.push(packet.buffer)
                };
            }
        };
        let mut start = largest_acknowledged - first_ack_range;
        check_range(start..largest_acknowledged + 1);
        for range in ack_range {
            let end = start - range.gap - 2;
            start = end - range.range;
            check_range(start..end + 1);
        }
        self.check_packet_lost(largest_acknowledged);
        Ok(())
    }

    fn handle_frames(&mut self, bid: u64, buffer: Writer) -> Result<(), QUICError> {
        let mut reader = Reader::from_slice(buffer.filled());
        let mut buf_ref = 0;
        while reader.unread_len() > 0 {
            let frame = QUICFrame::from_reader(&mut reader).unwrap();
            // println!("{:?}", frame);
            match frame {
                QUICFrame::Ack {
                    largest_acknowledged,
                    first_ack_range,
                    ack_range,
                    ack_delay, ..
                } => self.handle_ack(largest_acknowledged, first_ack_range, ack_range, ack_delay)?,
                QUICFrame::ConnectionCloseTrp { reason, err_code, .. } =>
                    return Err(QUICError::TransportError { reason: reason.to_string(), err_code }),
                QUICFrame::ConnectionCloseApp { reason, err_code, .. } =>
                    return Err(QUICError::TransportError { reason: reason.to_string(), err_code }),
                QUICFrame::Crypto { offset, buf_pos, .. } => {
                    #[cfg(feature = "log")]
                    trace!("[QUIC Frame] off={}; pd={}; pos={:?};", offset, buf_pos.len(), buf_pos);
                    let queues = self.buffer_queues.entry(QId::HId).or_insert_with(|| Vec::with_capacity(30));
                    queues.push(Queue {
                        bid,
                        fin: false,
                        offset,
                        pos: buf_pos,
                    });
                    buf_ref += 1;
                }
                QUICFrame::Stream { flag, sid, offset, buf_pos, .. } => {
                    #[cfg(feature = "log")]
                    trace!("[QUIC Frame] fin={}; sid={}; off={}; pd={}; pos={:?}", flag.fin(), sid, offset, buf_pos.len(), buf_pos);
                    let queues = self.buffer_queues.entry(QId::AId(sid)).or_insert_with(|| Vec::with_capacity(30));
                    queues.push(Queue {
                        bid,
                        fin: flag.fin(),
                        offset,
                        pos: buf_pos,
                    });
                    buf_ref += 1;
                }
                QUICFrame::HandshakeDone => {
                    let lost_nums = self.sent_packets.iter().flat_map(|(pn, packet)| {
                        if packet.flag.packet_type() == PacketType::Handshake {
                            Some(*pn)
                        } else { None }
                    }).collect::<Vec<_>>();
                    for lost_num in lost_nums {
                        if let Some(packet) = self.sent_packets.remove(&lost_num) {
                            self.idle_buffer.push(packet.buffer);
                        }
                    }
                    self.lost_packets.retain(|x| x.flag.packet_type() != PacketType::Handshake &&
                        x.flag.packet_type() != PacketType::Initial);
                    self.conn.recv_nums_mut().last_sent = Instant::now();
                    if let Some(packets) = self.udp_read_packets.remove(&PacketType::Initial) {
                        for packet in packets {
                            self.idle_buffer.push(packet);
                        }
                    }
                    if let Some(packets) = self.udp_read_packets.remove(&PacketType::Handshake) {
                        for packet in packets {
                            self.idle_buffer.push(packet);
                        }
                    }
                }
                QUICFrame::Ping |
                QUICFrame::Padding(_) |
                QUICFrame::NewConnectionId { .. } |
                QUICFrame::MaxStreamsBidi(_) |
                QUICFrame::MaxStreamData { .. } |
                QUICFrame::NewToken(_) => {}
                _ => unreachable!()
            }
        }
        if buf_ref != 0 { self.task_buffer.insert(bid, (buffer, buf_ref)); }
        Ok(())
    }

    pub(crate) fn handle_queues<F>(&mut self, buffer: Buffer, streams: &mut HashMap<u64, http3::H3StreamParam>, mut worker: F) -> HlsResult<()>
    where
        F: FnMut(&mut HashMap<u64, http3::H3StreamParam>, &u64, &mut Vec<Queue>, &HashMap<u64, (Writer, usize)>) -> HlsResult<Option<u64>>,
    {
        self.handle_packet(buffer)?;
        let mut keys = Vec::with_capacity(self.buffer_queues.len());

        for (qid, queues) in &mut self.buffer_queues {
            while !queues.is_empty() {
                let bid = match qid {
                    QId::AId(sid) => worker(streams, sid, queues, &self.task_buffer)?,
                    QId::HId => {
                        let pos = queues.iter().position(|x| x.offset == self.tr_last_offset);
                        let Some(pos) = pos else { break };
                        let queue = queues.remove(pos);
                        let (buffer, _) = &self.task_buffer[&queue.bid];
                        self.tls_read_buffer.check_move(queue.pos.len())?;
                        if self.tls_read_buffer.unfilled_len() < queue.pos.len() {
                            #[cfg(all(debug_assertions, feature = "log"))]
                            warn!("[QUIC] resize buffer = {}", self.tls_read_buffer.capacity()*2);
                            self.tls_read_buffer.resize(queue.pos.len() - self.tls_read_buffer.unfilled_len())?;
                        }
                        self.tr_last_offset += queue.pos.len();
                        self.tls_read_buffer.write_slice(buffer.slice(queue.pos))?;
                        Some(queue.bid)
                    }
                };
                let Some(bid) = bid else { break };
                QUICStream::<S>::free_buffer(&mut self.task_buffer, &mut self.idle_buffer, bid)?;
            }
            if queues.is_empty() { keys.push(*qid) }
        }
        for key in keys {
            self.buffer_queues.remove(&key);
        }
        Ok(())
    }


    pub fn alloc_buffer(&mut self) -> Buffer {
        let mut buffer = self.idle_buffer.pop().unwrap_or_else(|| Buffer::with_capacity(1500));
        buffer.reset();
        assert!(buffer.is_empty());
        assert_eq!(buffer.offset(), 0usize..0);
        buffer
    }

    pub fn write_packet(&mut self, buffer: Buffer, flag: QUICFlag, ack: bool) -> QUICPacketWrite<'_, S> {
        QUICPacketWrite {
            buffer: Some(buffer),
            flag,
            stream: self,
            ack,
        }
    }

    pub fn make_message(&mut self, buffer: Buffer, flag: QUICFlag, ack: bool) -> Result<(), RlsError> {
        self.conn.make_message(buffer.filled(), &mut self.udp_write_buffer, flag)?;
        if !ack {
            self.sent_packets.insert(self.conn.seq - 1, SentPacket {
                sent_at: Instant::now(),
                flag,
                buffer,
            });
        }
        Ok(())
    }
}

#[cfg(all(feature = "async", feature = "quic"))]
impl QUICStream<tokio::net::UdpSocket> {
    pub fn poll_flush(&mut self, cx: &mut Context) -> Poll<Result<(), QUICError>> {
        match self.socket.poll_send_to(cx, self.udp_write_buffer.filled(), self.addr)? {
            Poll::Ready(ready) => {
                debug_assert_eq!(ready, self.udp_write_buffer.filled().len());
                self.udp_write_buffer.used_empty(ready);
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl QUICStream<std::net::UdpSocket> {
    pub fn send(&mut self, buf: Buffer, flag: QUICFlag, ack: bool) -> Result<(), QUICError> {
        self.make_message(buf, flag, ack)?;
        let len = self.socket.send_to(self.udp_write_buffer.filled(), self.addr)?;
        debug_assert_eq!(len, self.udp_write_buffer.filled().len());
        Ok(())
    }
}

impl<S> StreamHandle for QUICStream<S> {
    fn stream_param(&mut self) -> (&Writer, StreamParam<'_>) {
        (&self.tls_read_buffer, StreamParam {
            handshake_finish: &mut self.handshake_finish,
            encrypted_channel: &mut self.encrypted_channel,
            hello_retrying: &mut self.hello_retrying,
            write_buffer: &mut self.tls_write_buffer,
            conn: self.conn.tls_conn(),
        })
    }
}
