use crate::{
    protocol::{self, Command, Rejection},
    relay::Relay,
    server::{Socket, SocketError, http_yield, monotonic_ms, unix_seconds},
    sync::Mutex,
    websocket::{Frames, Message, ProtocolError, frame},
};

// A session owns its WebSocket connection. Only relay state is shared across workers.
static RELAY: Mutex<Relay> = Mutex::new(Relay::new());
pub const POLL_MS: u32 = 50;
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

    pub fn run(&self, socket: &mut Socket<'_>) -> Result<(), SocketError> {
        let mut frames = Frames::default();
        let mut input = [0; 2048];
        let mut unread = &[][..];
        let mut next_ping = monotonic_ms() + PING_INTERVAL_MS;
        let mut ping_number = 0u32;
        let mut awaiting_pong = false;
        let mut rate = RateLimit::new();

        loop {
            if monotonic_ms() >= next_ping {
                if awaiting_pong {
                    return socket
                        .write_all(&ProtocolError::new(1001, "Ping timed out").close_frame());
                }
                ping_number = ping_number.wrapping_add(1);
                socket.write_all(&frame(9, &ping_number.to_be_bytes()))?;
                awaiting_pong = true;
                next_ping = monotonic_ms() + PING_INTERVAL_MS;
            }

            // Release the shared lock before serializing a reply or writing to a slow peer.
            let mut nonblocking = false;
            for sent in 1..=DELIVERY_BATCH {
                let next = RELAY.lock().next(self.0);
                let reply = match next {
                    Ok(Some(reply)) => reply,
                    Ok(None) => break,
                    Err(()) => {
                        return socket.write_all(
                            &ProtocolError::new(1008, "Delivery queue full").close_frame(),
                        );
                    }
                };
                socket.write_all(&frame(1, reply.to_json().as_bytes()))?;
                nonblocking = sent == DELIVERY_BATCH;
            }

            // At most one socket read per turn lets live deliveries interleave with partial frames.
            if unread.is_empty() {
                let len = match socket.read(&mut input, nonblocking) {
                    Ok(0) => return Ok(()),
                    Ok(len) => len,
                    Err(SocketError::Timeout) => 0,
                    Err(error) => return Err(error),
                };
                unread = &input[..len];
            }
            match frames.receive(&mut unread) {
                Ok(Some(Message::Text(text))) => {
                    // JSON parsing, event hashing and signature verification do not hold the lock.
                    let command = protocol::parse(&text, !rate.admit());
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
                Ok(Some(Message::Ping(payload))) => socket.write_all(&frame(10, &payload))?,
                Ok(Some(Message::Pong(payload))) => {
                    if payload == ping_number.to_be_bytes() {
                        awaiting_pong = false;
                    }
                }
                Ok(Some(Message::Close(payload))) => return socket.write_all(&frame(8, &payload)),
                Ok(None) => {}
                Err(error) => return socket.write_all(&error.close_frame()),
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
