//! Serves the HTTP and WebSocket connections accepted by lwIP.

use alloc::vec::Vec;

use crate::{connection::Connection, relay::Relay};

// Abort a connection whose pending output has not moved for this long.
const STALL_MS: u64 = 3000;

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
    /// When pending output last moved, or None while nothing waits to be sent.
    stalled_since: Option<u64>,
}

impl<T: Transport> Client<T> {
    /// Writes as much output as the peer takes and returns whether any went.
    fn flush(&mut self, relay: &mut Relay) -> bool {
        let mut moved = false;
        loop {
            let output = self.connection.output(relay);
            if output.is_empty() {
                return moved;
            }
            let n = self.peer.write(output);
            if n == 0 {
                return moved;
            }
            self.connection.consume(n);
            moved = true;
        }
    }

    /// Returns the next application deadline, or None if the peer can be released.
    fn service(&mut self, relay: &mut Relay, now_ms: u64, unix_s: i64) -> Option<u64> {
        self.connection.handle_timeout(now_ms);
        let mut moved = false;
        let mut received = false;
        let mut eof = false;
        loop {
            moved |= self.flush(relay);
            let waiting = !self.connection.output(relay).is_empty();
            match self.peer.input() {
                Input::Reset => return None,
                // The connection takes more input only after its output drains.
                _ if waiting => break,
                Input::Eof => {
                    eof = true;
                    break;
                }
                Input::Bytes(input) if !self.connection.is_closed() => {
                    let used = self.connection.receive(relay, input, now_ms, unix_s);
                    if used == 0 {
                        break;
                    }
                    self.peer.consume(used);
                    received = true;
                }
                _ => break,
            }
        }
        let finished = self.connection.is_closed() || eof;
        let waiting = !self.connection.output(relay).is_empty();
        if finished && !waiting && self.peer.close() {
            return None;
        }
        // Output waiting in the connection, or behind a close that TCP has refused, must move.
        if waiting || finished {
            let since = match self.stalled_since {
                Some(since) if !moved => since,
                _ => now_ms,
            };
            if now_ms >= since + STALL_MS {
                return None;
            }
            self.stalled_since = Some(since);
        } else {
            self.stalled_since = None;
        }
        if received {
            // Input may also have queued live events for clients already served this pass.
            return Some(now_ms);
        }
        let stall = self.stalled_since.map(|since| since + STALL_MS);
        [self.connection.poll_timeout(), stall].into_iter().flatten().min()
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

    pub fn accept(&mut self, peer: T, now_ms: u64) {
        self.clients.push(Client {
            peer,
            connection: Connection::new(now_ms),
            stalled_since: None,
        });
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
        earliest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Command, Event};
    use crate::relay::MAX_SESSIONS;
    use alloc::format;
    const UPGRADE: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    /// Stores `count` unsigned events of `size` content bytes. The relay trusts its caller, so
    /// they skip the signature check that parsing does.
    fn seed(relay: &mut Relay, count: usize, size: usize) {
        let id = relay.connect().unwrap();
        for n in 0..count {
            relay.handle(
                id,
                Command::Event(Event {
                    id: format!("{n:064x}"),
                    pubkey: format!("{:064x}", 1),
                    created_at: 1_699_000_000 + n as i64,
                    kind: 1,
                    tags: Vec::new(),
                    content: "x".repeat(size),
                    sig: format!("{:0128x}", 0),
                }),
            );
        }
        relay.disconnect(id);
    }

    /// A masked client frame with an all-zero mask.
    fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = alloc::vec![0x80 | opcode];
        match payload.len() {
            n @ 0..=125 => bytes.push(0x80 | n as u8),
            n => {
                bytes.push(0x80 | 126);
                bytes.extend((n as u16).to_be_bytes());
            }
        }
        bytes.extend([0; 4]);
        bytes.extend(payload);
        bytes
    }

    fn text(command: &str) -> Vec<u8> {
        client_frame(1, command.as_bytes())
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
    fn output_that_stops_moving_for_three_seconds_is_aborted() {
        let mut net = replay();
        // Reading restarts the clock.
        net.clients[0].peer.read(1024);
        assert_eq!(net.service(2_000, NOW), Some(5_000));
        assert_eq!(net.service(4_999, NOW), Some(5_000));
        net.service(5_000, NOW);
        assert!(net.clients.is_empty());
        assert!((0..MAX_SESSIONS).all(|_| net.relay.connect().is_some()));
    }
}
