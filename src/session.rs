use alloc::vec;
use embedded_io::ErrorKind;
use embedded_io_websocket::{
    FramerError, FramerState, ReadResult, WebSocketCloseStatusCode as Close,
    WebSocketSendMessageType::Text, WebSocketServer, blocking::Framer,
};
use spin::Mutex;

use crate::{
    protocol::{self, Command, Rejection},
    relay::Relay,
    server::{Socket, http_yield, monotonic_ms, unix_seconds},
};

// A session owns its WebSocket encoder. Only relay state is shared across workers.
static RELAY: Mutex<Relay> = Mutex::new(Relay::new());
pub const POLL_MS: u32 = 50;
const MAX_MESSAGE: usize = 64 * 1024;
const WRITE_TIMEOUT_MS: u64 = 3000;
const PING_INTERVAL_MS: u64 = 60_000;
const DELIVERY_BATCH: usize = 16;
const MAX_FUTURE_SECONDS: i64 = 15 * 60;

struct RateLimit {
    credit_ms: u64,
    updated: u64,
}

impl RateLimit {
    // One command per 50 ms, with up to 40 commands of burst capacity.
    const COST: u64 = 50;
    const CAPACITY: u64 = 40 * Self::COST;

    fn new() -> Self {
        Self {
            credit_ms: Self::CAPACITY,
            updated: monotonic_ms(),
        }
    }

    fn admit(&mut self) -> bool {
        let now = monotonic_ms();
        self.credit_ms = (self.credit_ms + (now - self.updated)).min(Self::CAPACITY);
        self.updated = now;
        if self.credit_ms < Self::COST {
            return false;
        }
        self.credit_ms -= Self::COST;
        true
    }
}

pub struct Session(usize);

impl Session {
    pub fn open() -> Option<Self> {
        RELAY.lock().connect().map(Self)
    }

    pub fn run(
        &self,
        socket: &mut Socket<'_>,
        websocket: &mut WebSocketServer,
    ) -> Result<(), FramerError<ErrorKind>> {
        let mut input = [0; 2048];
        let mut output = [0; 2048];
        let mut message = vec![0; MAX_MESSAGE];
        let mut state = FramerState::new();
        let mut next_ping = monotonic_ms() + PING_INTERVAL_MS;
        let mut rate = RateLimit::new();

        loop {
            let awaiting_pong = state.awaiting_pong();
            let mut framer = Framer::new(&mut input, &mut state, &mut output, websocket);
            socket.write_deadline = monotonic_ms() + WRITE_TIMEOUT_MS;
            if monotonic_ms() >= next_ping {
                if awaiting_pong {
                    return framer.close(
                        socket,
                        Close::EndpointUnavailable,
                        Some("Ping timed out"),
                    );
                }
                framer.ping(socket)?;
                next_ping = monotonic_ms() + PING_INTERVAL_MS;
            }

            // Release the shared lock before serializing a reply or writing to a slow peer.
            socket.nonblocking_read = false;
            for sent in 1..=DELIVERY_BATCH {
                let next = RELAY.lock().next(self.0);
                let reply = match next {
                    Ok(Some(reply)) => reply,
                    Ok(None) => break,
                    Err(()) => {
                        return framer.close(
                            socket,
                            Close::PolicyViolation,
                            Some("Delivery queue full"),
                        );
                    }
                };
                socket.write_deadline = monotonic_ms() + WRITE_TIMEOUT_MS;
                framer.write(socket, Text, true, reply.to_json().as_bytes())?;
                socket.nonblocking_read = sent == DELIVERY_BATCH;
            }

            // A short read deadline lets idle or partially fragmented clients receive live events.
            // The framer retains partial reads in the same buffers across timeouts.
            socket.read_deadline = monotonic_ms() + u64::from(POLL_MS);
            socket.write_deadline = monotonic_ms() + WRITE_TIMEOUT_MS;
            match framer.read(socket, &mut message) {
                Ok(ReadResult::Text(text)) => {
                    // JSON parsing, event hashing and signature verification do not hold the lock.
                    let command = protocol::parse(text, !rate.admit());
                    let mut relay = RELAY.lock();
                    match command {
                        Ok(Command::Event(event))
                            if event.created_at > unix_seconds() + MAX_FUTURE_SECONDS =>
                        {
                            relay.reject(self.0, Rejection::Event(event.id, "invalid: created_at exceeds the relay clock by more than 15 minutes"));
                        }
                        Ok(command) => relay.handle(self.0, command),
                        Err(error) => relay.reject(self.0, error),
                    }
                }
                Ok(ReadResult::Binary(_)) => {
                    return framer.close(
                        socket,
                        Close::InvalidMessageType,
                        Some("Expected a Nostr text message"),
                    );
                }
                Ok(ReadResult::Pong(_)) | Err(FramerError::Io(ErrorKind::TimedOut)) => {}
                Ok(ReadResult::Closed { .. } | ReadResult::Disconnected) => return Ok(()),
                Err(error) => return Err(error),
            }
            // SAFETY: This is a worker on Unikraft's cooperative scheduler.
            unsafe { http_yield() };
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        RELAY.lock().disconnect(self.0);
    }
}
