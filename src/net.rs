//! Fair scheduling of the HTTP and WebSocket connections accepted by lwIP.

use alloc::vec::Vec;
use core::fmt;

use crate::connection::Connection;
use crate::relay::{MAX_RESIDENT_BYTES, Relay, Stats};

const MESSAGES_PER_PASS: usize = 16;
const DRAIN_MS: u64 = 10_000;

pub enum Input<'a> {
    Bytes(&'a [u8]),
    Pending,
    Eof,
    Reset,
}

/// A peer keeps unread bytes until consumed and owns the copies accepted by write.
/// Dropping a peer aborts it unless close has already handed it back to TCP.
pub trait Transport {
    fn input(&mut self) -> Input<'_>;
    fn consume(&mut self, used: usize);
    fn write(&mut self, bytes: &[u8]) -> usize;
    fn close(&mut self) -> bool;
}

struct Client<T> {
    peer: T,
    connection: Connection,
    drain_deadline: Option<u64>,
}

impl<T: Transport> Client<T> {
    fn flush(&mut self, relay: &mut Relay) {
        loop {
            let output = self.connection.output(relay);
            if output.is_empty() {
                return;
            }
            let n = self.peer.write(output);
            if n == 0 {
                return;
            }
            self.connection.consume(n);
        }
    }

    /// Returns the next application deadline, or None if the peer can be released.
    fn service(&mut self, relay: &mut Relay, now_ms: u64, unix_s: i64) -> Option<u64> {
        self.connection.handle_timeout(now_ms);
        let mut received = false;
        let mut eof = false;
        for _ in 0..MESSAGES_PER_PASS {
            match self.peer.input() {
                Input::Reset => return None,
                Input::Eof => {
                    self.connection.receive_eof();
                    eof = true;
                    break;
                }
                Input::Bytes(input) if !self.connection.is_closed() => {
                    // Parsing and dispatching the next message needs temporary allocations.
                    if crate::heap::under_pressure() {
                        return None;
                    }
                    let used = self.connection.receive(relay, input, now_ms, unix_s);
                    if used == 0 {
                        break;
                    }
                    self.peer.consume(used);
                    received = true;
                    self.flush(relay);
                }
                _ => break,
            }
        }
        self.flush(relay);
        if self.connection.is_closed() || eof {
            if self.connection.output(relay).is_empty() && self.peer.close() {
                return None;
            }
            let deadline = *self.drain_deadline.get_or_insert(now_ms + DRAIN_MS);
            return (now_ms < deadline).then_some(if received { now_ms } else { deadline });
        }
        if received {
            // Input may also have queued live events for clients already served this pass.
            Some(now_ms)
        } else {
            self.connection.poll_timeout()
        }
    }
}

/// A snapshot of the relay's state for the console.
pub struct Status {
    pub uptime_s: u64,
    pub connections: usize,
    pub relay: Stats,
    pub heap_used: usize,
    pub heap_size: usize,
    pub low_memory: bool,
}

/// Bytes in KiB below 1 MiB and in MiB above, with one decimal place rounded down, since the
/// kernel has no floats.
struct Bytes(usize);

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MIB: u64 = 1024 * 1024;
        let (unit, name) = if self.0 as u64 >= MIB {
            (MIB, "MiB")
        } else {
            (1024, "KiB")
        };
        let tenths = self.0 as u64 * 10 / unit;
        write!(f, "{}.{} {name}", tenths / 10, tenths % 10)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.uptime_s;
        let relay = &self.relay;
        write!(
            f,
            "Status: up {}d {:02}:{:02}:{:02}, {} connections, {} WebSocket, {} subscriptions, \
             {} events in {} of {}, {} accepted, {} rejected, heap {} of {} used",
            s / 86400,
            s / 3600 % 24,
            s / 60 % 60,
            s % 60,
            self.connections,
            relay.sessions,
            relay.subscriptions,
            relay.events,
            Bytes(relay.event_bytes),
            Bytes(MAX_RESIDENT_BYTES),
            relay.accepted,
            relay.rejected,
            Bytes(self.heap_used),
            Bytes(self.heap_size),
        )?;
        if self.low_memory {
            f.write_str(", low on memory")?;
        }
        Ok(())
    }
}

pub struct Net<T> {
    clients: Vec<Client<T>>,
    relay: Relay,
}

impl<T: Transport> Net<T> {
    pub fn new() -> Self {
        Self {
            clients: Vec::new(),
            relay: Relay::new(),
        }
    }

    pub fn status(&self, uptime_s: u64) -> Status {
        Status {
            uptime_s,
            connections: self.clients.len(),
            relay: self.relay.stats(),
            heap_used: crate::heap::used(),
            heap_size: crate::heap::capacity(),
            low_memory: crate::heap::under_pressure(),
        }
    }

    pub fn accept(&mut self, peer: T, now_ms: u64) -> bool {
        if crate::heap::under_pressure() || self.clients.try_reserve(1).is_err() {
            return false;
        }
        self.clients.push(Client {
            peer,
            connection: Connection::new(now_ms),
            drain_deadline: None,
        });
        true
    }

    /// Gives each live peer a turn and returns the earliest monotonic application deadline.
    pub fn service(&mut self, now_ms: u64, unix_s: i64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        let mut i = 0;
        while i < self.clients.len() {
            let deadline = match self.clients[i].service(&mut self.relay, now_ms, unix_s) {
                Some(deadline) => {
                    i += 1;
                    deadline
                }
                None => {
                    self.clients
                        .swap_remove(i)
                        .connection
                        .release(&mut self.relay);
                    now_ms
                }
            };
            earliest = Some(earliest.map_or(deadline, |at| at.min(deadline)));
        }
        if self.clients.len() < self.clients.capacity() / 2 && crate::heap::under_pressure() {
            // Reclaim the high-water allocation after a burst. A failed move leaves every
            // connection in place and can be retried as more peers leave.
            let mut compact = Vec::new();
            if compact.try_reserve_exact(self.clients.len()).is_ok() {
                compact.append(&mut self.clients);
                self.clients = compact;
            }
        }
        earliest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::String};
    use nostrwire::{ClientMessage, Event};
    const UPGRADE: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    /// Stores `count` unsigned events of `size` content bytes. The relay trusts its caller, so
    /// they skip the signature check that parsing does.
    fn seed(relay: &mut Relay, count: usize, size: usize) {
        let id = relay.connect().unwrap();
        for n in 0..count {
            relay.handle(
                id,
                ClientMessage::Event(Event {
                    id: {
                        let mut id = [0; 32];
                        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
                        id
                    },
                    pubkey: [1; 32],
                    created_at: 1_699_000_000 + n as i64,
                    kind: 1,
                    tags: Vec::new(),
                    content: "x".repeat(size),
                    sig: [0; 64],
                }),
            );
        }
        relay.disconnect(id);
    }

    fn client_frame(opcode: u8, data: &[u8]) -> Vec<u8> {
        crate::connection::client_frame(0x80 | opcode, data)
    }

    fn text(command: &str) -> Vec<u8> {
        client_frame(1, command.as_bytes())
    }

    /// Splits what a client reads into the response head and the server's frames.
    #[derive(Default)]
    struct Stream {
        bytes: Vec<u8>,
        head_read: bool,
    }

    impl Stream {
        fn frames(&mut self, data: &[u8]) -> Vec<(u8, Vec<u8>)> {
            self.bytes.extend_from_slice(data);
            if !self.head_read {
                let Some(end) = self.bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return Vec::new();
                };
                assert!(self.bytes.starts_with(b"HTTP/1.1 101 "));
                self.bytes.drain(..end + 4);
                self.head_read = true;
            }
            let mut frames = Vec::new();
            loop {
                let (len, start) = match self.bytes[..] {
                    [_, 126, a, b, ..] => (u16::from_be_bytes([a, b]) as usize, 4),
                    [_, 127, ..] => panic!("unexpected 64-bit length"),
                    [_, n, ..] if n < 126 => (n as usize, 2),
                    _ => return frames,
                };
                if self.bytes.len() < start + len {
                    return frames;
                }
                let opcode = self.bytes[0] & 15;
                frames.push((opcode, self.bytes[start..start + len].to_vec()));
                self.bytes.drain(..start + len);
            }
        }
    }

    // Model lwIP's accepted input and bounded send queue, stepping virtual time independently.
    struct Buffer {
        input: Vec<u8>,
        output: Vec<u8>,
        capacity: usize,
        eof: bool,
        reset: bool,
        allow_close: bool,
    }

    impl Buffer {
        fn new(input: &[u8]) -> Self {
            Self {
                input: input.to_vec(),
                output: Vec::new(),
                capacity: 64 * 1024,
                eof: false,
                reset: false,
                allow_close: true,
            }
        }

        fn read(&mut self, n: usize) -> Vec<u8> {
            self.output.drain(..n.min(self.output.len())).collect()
        }
    }

    impl Transport for Buffer {
        fn input(&mut self) -> Input<'_> {
            if self.reset {
                Input::Reset
            } else if !self.input.is_empty() {
                Input::Bytes(&self.input)
            } else if self.eof {
                Input::Eof
            } else {
                Input::Pending
            }
        }

        fn consume(&mut self, used: usize) {
            self.input.drain(..used);
        }

        fn write(&mut self, bytes: &[u8]) -> usize {
            let n = bytes.len().min(self.capacity - self.output.len());
            self.output.extend_from_slice(&bytes[..n]);
            n
        }

        fn close(&mut self) -> bool {
            self.allow_close
        }
    }

    const NOW: i64 = 1_700_000_000;

    fn replay() -> Net<Buffer> {
        let mut net = Net::new();
        seed(&mut net.relay, 100, 16 * 1024);
        let mut peer = Buffer::new(UPGRADE);
        peer.input.extend(text(r#"["REQ","h",{}]"#));
        net.accept(peer, 0);
        net.service(0, NOW);
        net
    }

    #[test]
    fn closed_connection_gets_ten_seconds_to_drain() {
        let mut net = replay();
        assert_eq!(net.service(60_000, NOW), Some(120_000));
        assert_eq!(net.service(120_000, NOW), Some(130_000));
        assert_eq!(net.service(129_999, NOW), Some(130_000));
        net.service(130_000, NOW);
        assert!(net.clients.is_empty());
        assert_eq!(net.relay.stats().sessions, 0);
    }

    #[test]
    fn slow_reader_that_answers_pings_stays_connected() {
        let mut net = replay();
        let mut stream = Stream::default();
        let (mut events, mut pings) = (0, 0);
        for now_ms in (0..250_000).step_by(100) {
            net.service(now_ms, NOW);
            let peer = &mut net.clients[0].peer;
            for (opcode, payload) in stream.frames(&peer.read(400)) {
                match opcode {
                    1 => {
                        assert!(payload.starts_with(br#"["EVENT","h","#));
                        events += 1;
                    }
                    9 => {
                        pings += 1;
                        peer.input.extend(client_frame(10, &payload));
                    }
                    _ => panic!("unexpected frame {opcode}"),
                }
            }
        }
        assert!(pings >= 3);
        assert!((1..100).contains(&events));
        assert_eq!(net.clients[0].drain_deadline, None);
    }

    #[test]
    fn close_sent_while_output_waits_drops_the_backlog() {
        let mut net = replay();
        let peer = &mut net.clients[0].peer;
        peer.input.extend(text(r#"["CLOSE","h"]"#));
        peer.input.extend(text(r#"["REQ","after",{"ids":[]}]"#));
        net.service(1_000, NOW);
        let mut stream = Stream::default();
        let mut replies = Vec::new();
        loop {
            let data = net.clients[0].peer.read(64 * 1024);
            if data.is_empty() {
                break;
            }
            replies.extend(stream.frames(&data).into_iter().map(|(opcode, payload)| {
                assert_eq!(opcode, 1);
                String::from_utf8(payload).unwrap()
            }));
            net.service(2_000, NOW);
        }
        let (last, history) = replies.split_last().unwrap();
        assert_eq!(last, r#"["EOSE","after"]"#);
        // Only the send queue and the already serialized refill preceded the CLOSE.
        assert!(history.len() <= 6);
        assert!(history.iter().all(|r| r.starts_with(r#"["EVENT","h","#)));
    }

    #[test]
    fn busy_client_takes_a_bounded_share_of_each_pass() {
        let mut net = Net::new();
        net.accept(Buffer::new(UPGRADE), 0);
        net.service(0, NOW);
        let pong = client_frame(10, b"");
        net.clients[0].peer.input = pong.repeat(3 * MESSAGES_PER_PASS);
        let mut other = Buffer::new(b"GET / HTTP/1.1\r\n\r\n");
        other.allow_close = false;
        net.accept(other, 0);
        assert_eq!(net.service(1, NOW), Some(1));
        assert_eq!(
            net.clients[0].peer.input.len(),
            2 * MESSAGES_PER_PASS * pong.len()
        );
        assert!(
            net.clients[1]
                .peer
                .output
                .ends_with(b"Please use a Nostr client to connect.\n")
        );
    }

    #[test]
    fn status_line_reports_counts_and_memory_in_tenths_of_a_mebibyte() {
        const MIB: usize = 1024 * 1024;
        let mut net = Net::new();
        net.accept(Buffer::new(UPGRADE), 0);
        net.service(0, NOW);
        let status = net.status(5);
        assert_eq!(
            (status.uptime_s, status.connections, status.relay.sessions),
            (5, 1, 1)
        );
        let mut status = Status {
            uptime_s: 93_784,
            connections: 12,
            relay: Stats {
                sessions: 8,
                subscriptions: 23,
                events: 1834,
                event_bytes: 5 * MIB + 210_000,
                accepted: 4210,
                rejected: 37,
            },
            // Just under 34.2 MiB.
            heap_used: 34 * MIB + MIB / 5 - 1,
            heap_size: 96 * MIB,
            low_memory: false,
        };
        assert_eq!(
            format!("{status}"),
            "Status: up 1d 02:03:04, 12 connections, 8 WebSocket, 23 subscriptions, \
             1834 events in 5.2 MiB of 16.0 MiB, 4210 accepted, 37 rejected, \
             heap 34.1 MiB of 96.0 MiB used"
        );
        status.uptime_s = 59;
        status.relay.event_bytes = 2048 + 50;
        status.heap_used = MIB - 1;
        status.low_memory = true;
        let line = format!("{status}");
        assert!(line.starts_with("Status: up 0d 00:00:59, "));
        assert!(line.contains(" events in 2.0 KiB of 16.0 MiB, "));
        assert!(line.ends_with(" heap 1023.9 KiB of 96.0 MiB used, low on memory"));
    }

    #[test]
    fn half_close_retries_and_reset_releases_an_open_session() {
        let mut net = Net::new();
        let mut half_closed = Buffer::new(b"GET / HTTP/1.1\r\n");
        half_closed.eof = true;
        half_closed.allow_close = false;
        net.accept(half_closed, 0);
        net.service(0, NOW);
        assert!(net.clients[0].peer.output.starts_with(b"HTTP/1.1 400 "));
        assert_eq!(net.service(1, NOW), Some(DRAIN_MS));
        net.clients[0].peer.allow_close = true;
        net.service(2, NOW);
        assert!(net.clients.is_empty());
        net.accept(Buffer::new(UPGRADE), 5);
        net.service(5, NOW);
        net.clients[0].peer.reset = true;
        net.service(6, NOW);
        assert!(net.clients.is_empty());
        assert_eq!(net.relay.stats().sessions, 0);
    }
}
