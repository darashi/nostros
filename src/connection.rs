//! Per-connection protocol state, from the HTTP request head through the WebSocket session.
//!
//! A `Connection` performs no I/O and reads no clock. The transport feeds it received bytes and
//! the current time, writes out what `output` returns, and closes the socket once `is_closed`
//! holds and the output is drained.

use alloc::{boxed::Box, vec::Vec};
use core::mem;
use nostrwire::relay::{Connection as WireConnection, Encoder, Received};
use nostrwire::websocket::Limits;

use crate::{
    protocol,
    relay::{DeliveryError, Relay},
};

const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_HEAD: usize = 4096;
const HANDSHAKE_MS: u64 = 3000;
const PING_INTERVAL_MS: u64 = 60_000;
// A refill pulls this much from the relay at most, so the relay's queue stays the one backlog.
const DELIVERY_BATCH: usize = 16;
const DELIVERY_BYTES: usize = 16 * 1024;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 38\r\nConnection: close\r\n\r\n";
const BODY: &[u8] = b"Please use a Nostr client to connect.\n";
const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HEADERS_TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

pub(crate) fn limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_header_bytes = MAX_HEAD;
    limits.max_message_bytes = MAX_MESSAGE_BYTES;
    limits.max_filters = 200;
    limits
}

fn has_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|&b| b == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token))
}

fn upgrade_requested(head: &[u8]) -> bool {
    head.split(|&b| b == b'\n').skip(1).any(|line| {
        let Some((name, value)) = field(line) else {
            return false;
        };
        name.eq_ignore_ascii_case(b"Sec-WebSocket-Key")
            || name.eq_ignore_ascii_case(b"Sec-WebSocket-Version")
            || name.eq_ignore_ascii_case(b"Upgrade") && has_token(value, b"websocket")
    })
}

fn field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut parts = line.splitn(2, |&b| b == b':');
    Some((parts.next()?, parts.next()?))
}

struct Session {
    id: usize,
    wire: WireConnection,
    encoder: Encoder,
    next_ping: u64,
    ping_number: u32,
    awaiting_pong: bool,
    // Control frames wait here until the output drains, so a peer that pings without reading
    // holds one pong rather than one per ping (RFC 6455 5.5.3 allows answering only the most
    // recent ping), and a peer that answers pings blindly holds one ping.
    ping_unsent: bool,
    pong: Option<Vec<u8>>,
}

enum State {
    Request { head: Vec<u8>, deadline: u64 },
    Open(Box<Session>),
}

pub struct Connection {
    state: State,
    output: Vec<u8>,
    closed: bool,
}

impl Connection {
    pub fn new(now_ms: u64) -> Self {
        Self {
            state: State::Request {
                head: Vec::new(),
                deadline: now_ms + HANDSHAKE_MS,
            },
            output: Vec::new(),
            closed: false,
        }
    }

    /// Consumes input up to the end of the request head or of one WebSocket message and returns
    /// the number of bytes used. Pass the rest on the next call. Input is taken whether or not
    /// output is pending: replies wait in the relay's bounded queue and a pong replaces any
    /// pong not yet sent, so the output does not grow with the input.
    pub fn receive(&mut self, relay: &mut Relay, input: &[u8], now_ms: u64, unix_s: i64) -> usize {
        if self.closed {
            return input.len();
        }
        match &mut self.state {
            State::Request { head, .. } => {
                let start = head.len().saturating_sub(3);
                let taken = input.len().min(MAX_HEAD - head.len());
                head.extend_from_slice(&input[..taken]);
                let Some(end) = head[start..].windows(4).position(|w| w == b"\r\n\r\n") else {
                    if head.len() == MAX_HEAD {
                        self.close(HEADERS_TOO_LARGE);
                    }
                    return taken;
                };
                let head_len = start + end + 4;
                let used = taken - (head.len() - head_len);
                head.truncate(head_len);
                let head = mem::take(head);
                self.route(relay, &head, now_ms);
                used
            }
            State::Open(session) => {
                let mut unread = input;
                match session.wire.receive(&mut unread) {
                    Some(Received::Message { message, text }) => {
                        match protocol::validate(&message, &text, unix_s) {
                            Ok(()) => relay.handle(session.id, message),
                            Err(reply) => relay.reject(session.id, reply),
                        }
                    }
                    Some(Received::Invalid { reply, text, .. }) => {
                        relay.reject(session.id, protocol::invalid_reply(reply, &text))
                    }
                    Some(Received::Write(pong)) => session.pong = Some(pong),
                    Some(Received::Pong(payload))
                        if payload == session.ping_number.to_be_bytes() =>
                    {
                        session.awaiting_pong = false;
                    }
                    Some(Received::WriteAndClose(bytes) | Received::Failed { bytes, .. }) => {
                        self.close(&bytes)
                    }
                    _ => {}
                }
                input.len() - unread.len()
            }
        }
    }

    /// A peer that half-closes after a partial HTTP request can still read the error response.
    pub fn receive_eof(&mut self) {
        if !self.closed
            && let State::Request { head, .. } = &self.state
            && !head.is_empty()
        {
            self.close(BAD_REQUEST);
        }
    }

    fn route(&mut self, relay: &mut Relay, head: &[u8], now_ms: u64) {
        let line = head.split(|&b| b == b'\r').next().unwrap_or_default();
        let mut parts = line.split(|&b| b == b' ');
        let fields = (parts.next(), parts.next(), parts.next(), parts.next());
        let (Some(method), Some(target), Some(b"HTTP/1.0" | b"HTTP/1.1"), None) = fields else {
            return self.close(BAD_REQUEST);
        };
        let path = target.split(|&b| b == b'?').next().unwrap_or_default();
        let (headers, body): (&[u8], &[u8]) = match (method, path) {
            _ if method.is_empty() || !path.starts_with(b"/") => (BAD_REQUEST, b""),
            (b"GET", b"/") if upgrade_requested(head) => {
                return self.upgrade(relay, head, now_ms);
            }
            (b"GET", b"/") => (OK, BODY),
            (b"HEAD", b"/") => (OK, b""),
            (b"GET" | b"HEAD", _) => (NOT_FOUND, b""),
            _ => (METHOD_NOT_ALLOWED, b""),
        };
        self.output.extend_from_slice(headers);
        self.close(body);
    }

    fn upgrade(&mut self, relay: &mut Relay, head: &[u8], now_ms: u64) {
        let mut wire = WireConnection::default()
            .without_compression()
            .with_limits(limits());
        let (response, encoder) = match wire.receive(&mut &head[..]) {
            Some(Received::Opened {
                response, encoder, ..
            }) => (response, encoder),
            Some(Received::WriteAndClose(response)) => return self.close(&response),
            _ => return self.close(BAD_REQUEST),
        };
        let Some(id) = relay.connect() else {
            return self.close(UNAVAILABLE);
        };
        self.output.extend_from_slice(&response);
        self.state = State::Open(Box::new(Session {
            id,
            wire,
            encoder,
            next_ping: now_ms + PING_INTERVAL_MS,
            ping_number: 0,
            awaiting_pong: false,
            ping_unsent: false,
            pong: None,
        }));
    }

    /// Bytes ready to send. Once those are drained, the next call adds any pending ping and pong
    /// and pulls a bounded batch of replies from the relay.
    pub fn output(&mut self, relay: &mut Relay) -> &[u8] {
        if self.output.is_empty()
            && self.output.capacity() >= DELIVERY_BYTES
            && crate::heap::under_pressure()
        {
            self.output = Vec::new();
        }
        if let (false, true, State::Open(session)) =
            (self.closed, self.output.is_empty(), &mut self.state)
        {
            if let Some(pong) = session.pong.take() {
                self.output.extend_from_slice(&pong);
            }
            if mem::take(&mut session.ping_unsent) {
                self.output.extend_from_slice(
                    &session
                        .encoder
                        .ping(&session.ping_number.to_be_bytes())
                        .expect("four-byte ping"),
                );
            }
            let id = session.id;
            for _ in 0..DELIVERY_BATCH {
                match relay.next(id) {
                    Ok(Some(reply)) => {
                        self.output
                            .extend_from_slice(&session.encoder.text(&reply.to_json()));
                    }
                    Ok(None) => break,
                    Err(error) => {
                        let (code, reason) = match error {
                            DeliveryError::QueueFull => (1008, "Delivery queue full"),
                            DeliveryError::Overloaded => (1013, "Relay overloaded"),
                        };
                        let close = session.wire.close(code, reason).expect("open WebSocket");
                        self.close(&close);
                        break;
                    }
                }
                if self.output.len() >= DELIVERY_BYTES {
                    break;
                }
            }
        }
        &self.output
    }

    pub fn consume(&mut self, sent: usize) {
        self.output.drain(..sent);
    }

    /// The monotonic time at which `handle_timeout` has work to do.
    pub fn poll_timeout(&self) -> Option<u64> {
        match &self.state {
            _ if self.closed => None,
            State::Request { deadline, .. } => Some(*deadline),
            State::Open(session) => Some(session.next_ping),
        }
    }

    pub fn handle_timeout(&mut self, now_ms: u64) {
        if self.poll_timeout().is_none_or(|at| now_ms < at) {
            return;
        }
        match &mut self.state {
            // The client did not finish its request head in time; drop it without a response.
            State::Request { .. } => self.closed = true,
            State::Open(session) if session.awaiting_pong => {
                let close = session
                    .wire
                    .close(1001, "Ping timed out")
                    .expect("open WebSocket");
                self.close(&close);
            }
            State::Open(session) => {
                session.ping_number = session.ping_number.wrapping_add(1);
                session.awaiting_pong = true;
                session.next_ping = now_ms + PING_INTERVAL_MS;
                session.ping_unsent = true;
            }
        }
    }

    /// Once closed, the connection takes no more input and the socket closes after the output
    /// is drained.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Frees the relay session. Call it exactly once, whenever the socket goes away.
    pub fn release(self, relay: &mut Relay) {
        if let State::Open(session) = self.state {
            relay.disconnect(session.id);
        }
    }

    fn close(&mut self, last: &[u8]) {
        self.output.extend_from_slice(last);
        self.closed = true;
    }
}

#[cfg(test)]
pub(crate) fn client_frame(first: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![first];
    match data.len() {
        0..=125 => bytes.push(0x80 | data.len() as u8),
        126..=65535 => {
            bytes.push(0xfe);
            bytes.extend((data.len() as u16).to_be_bytes());
        }
        _ => {
            bytes.push(0xff);
            bytes.extend((data.len() as u64).to_be_bytes());
        }
    }
    let mask = [0x17, 0x63, 0xdb, 0x9a];
    bytes.extend(mask);
    bytes.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::String};

    const UPGRADE: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    const NOW: i64 = 1_700_000_000;

    // Feeds input the way a transport does and returns everything the connection sends.
    fn feed(
        connection: &mut Connection,
        relay: &mut Relay,
        mut input: &[u8],
        now_ms: u64,
    ) -> Vec<u8> {
        let mut sent = Vec::new();
        loop {
            sent.extend_from_slice(drain(connection, relay).as_slice());
            if input.is_empty() || connection.is_closed() {
                break;
            }
            let used = connection.receive(relay, input, now_ms, NOW);
            input = &input[used..];
        }
        sent.extend_from_slice(drain(connection, relay).as_slice());
        sent
    }

    fn drain(connection: &mut Connection, relay: &mut Relay) -> Vec<u8> {
        let mut sent = Vec::new();
        loop {
            let output = connection.output(relay).to_vec();
            if output.is_empty() {
                return sent;
            }
            connection.consume(output.len());
            sent.extend(output);
        }
    }

    fn respond(request: &[u8]) -> (String, bool) {
        let mut relay = Relay::new();
        let mut connection = Connection::new(0);
        let sent = feed(&mut connection, &mut relay, request, 0);
        (String::from_utf8(sent).unwrap(), connection.is_closed())
    }

    fn client_frame(opcode: u8, data: &[u8]) -> Vec<u8> {
        super::client_frame(0x80 | opcode, data)
    }

    fn server_frames(mut bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut frames = Vec::new();
        while let [first, second, rest @ ..] = bytes {
            let (len, rest) = match second {
                126 => (u16::from_be_bytes([rest[0], rest[1]]) as usize, &rest[2..]),
                127 => panic!("unexpected 64-bit length"),
                n => (*n as usize, rest),
            };
            frames.push((first & 15, rest[..len].to_vec()));
            bytes = &rest[len..];
        }
        assert!(bytes.is_empty());
        frames
    }

    fn close_code(bytes: &[u8]) -> u16 {
        let [(8, payload)] = &server_frames(bytes)[..] else {
            panic!("expected one close frame")
        };
        u16::from_be_bytes([payload[0], payload[1]])
    }

    fn texts(bytes: &[u8]) -> Vec<String> {
        server_frames(bytes)
            .into_iter()
            .map(|(opcode, payload)| {
                assert_eq!(opcode, 1);
                String::from_utf8(payload).unwrap()
            })
            .collect()
    }

    fn open(relay: &mut Relay, now_ms: u64) -> Connection {
        let mut connection = Connection::new(now_ms);
        let sent = feed(&mut connection, relay, UPGRADE, now_ms);
        assert!(sent.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(!connection.is_closed());
        connection
    }

    fn validation_event() -> &'static str {
        include_str!("../tests/guest/data/events.tsv")
            .lines()
            .find_map(|line| line.strip_prefix("validation\t"))
            .unwrap()
    }

    #[test]
    fn plain_http_responses() {
        let (sent, closed) = respond(b"GET /?x HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(sent.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(sent.ends_with("\r\n\r\nPlease use a Nostr client to connect.\n"));
        assert!(closed);
        let (sent, _) = respond(b"HEAD / HTTP/1.0\r\n\r\n");
        assert!(sent.starts_with("HTTP/1.1 200 OK\r\n") && sent.ends_with("\r\n\r\n"));
        for (request, status) in [
            (&b"GET /missing HTTP/1.1\r\n\r\n"[..], "404"),
            (b"POST / HTTP/1.1\r\n\r\n", "405"),
            (b"GET / HTTP/2\r\n\r\n", "400"),
            (b"GET x HTTP/1.1\r\n\r\n", "400"),
            (b"GET / HTTP/1.1 extra\r\n\r\n", "400"),
        ] {
            let (sent, closed) = respond(request);
            assert!(sent.starts_with(&format!("HTTP/1.1 {status} ")), "{sent}");
            assert!(closed);
        }
    }

    #[test]
    fn request_head_limit() {
        let mut head = b"GET / HTTP/1.1\r\nX: ".to_vec();
        head.resize(MAX_HEAD - 4, b'a');
        head.extend(b"\r\n\r\n");
        assert!(respond(&head).0.starts_with("HTTP/1.1 200 "));
        head.insert(20, b'a');
        assert!(respond(&head).0.starts_with("HTTP/1.1 431 "));
    }

    #[test]
    fn handshake_deadline() {
        let mut relay = Relay::new();
        let mut connection = Connection::new(1000);
        connection.receive(&mut relay, b"GET / HTTP/1.1\r\n", 1500, NOW);
        assert_eq!(connection.poll_timeout(), Some(4000));
        connection.handle_timeout(3999);
        assert!(!connection.is_closed());
        connection.handle_timeout(4000);
        assert!(connection.is_closed());
        assert!(connection.output(&mut relay).is_empty());
        assert_eq!(connection.poll_timeout(), None);
    }

    #[test]
    fn handshake_and_first_frame_split_at_every_position() {
        let bytes = [UPGRADE, &client_frame(9, b"hi")].concat();
        for split in 0..=bytes.len() {
            let mut relay = Relay::new();
            let mut connection = Connection::new(0);
            let mut sent = feed(&mut connection, &mut relay, &bytes[..split], 0);
            sent.extend(feed(&mut connection, &mut relay, &bytes[split..], 0));
            let head_len = sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            assert!(sent.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
            assert!(
                String::from_utf8_lossy(&sent[..head_len])
                    .contains("\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n")
            );
            assert_eq!(
                server_frames(&sent[head_len..]),
                [(10, b"hi".to_vec())],
                "split at {split}"
            );
        }
    }

    #[test]
    fn rejected_upgrades() {
        let request = String::from_utf8(UPGRADE.to_vec()).unwrap();
        let (sent, closed) = respond(request.replace("Version: 13", "Version: 12").as_bytes());
        assert!(sent.starts_with("HTTP/1.1 426 ") && closed);
        for bad in [
            request.replace("1.1", "1.0"),
            request.replace("Host: localhost\r\n", ""),
            request.replace("localhost", "[::1]:bad"),
            request.replace("localhost", "localhost\r\nHost: localhost"),
            request.replace("Host:", "Host :"),
            request.replace("Upgrade: websocket", "Upgrade: ws"),
            request.replace("Connection: Upgrade", "Connection: keep-alive"),
            request.replace("ZQ==", "ZR=="),
            request.replace("Version: 13", "Version: 13\r\nSec-WebSocket-Version: 13"),
            request.replace("Host:", "Content-Length: 1\r\nHost:"),
            request.replace("Host:", "Transfer-Encoding: chunked\r\nHost:"),
        ] {
            let (sent, closed) = respond(bad.as_bytes());
            assert!(sent.starts_with("HTTP/1.1 400 ") && closed, "{bad}");
        }
        let offered = request.replace(
            "Host:",
            "Sec-WebSocket-Extensions: permessage-deflate\r\nHost:",
        );
        let (sent, closed) = respond(offered.as_bytes());
        assert!(sent.starts_with("HTTP/1.1 101 ") && !closed);
        assert!(!sent.contains("Sec-WebSocket-Extensions"));
    }

    #[test]
    fn overlapping_upgrades_release_their_sessions() {
        let mut relay = Relay::new();
        let sessions: Vec<_> = (0..1024).map(|_| open(&mut relay, 0)).collect();
        assert_eq!(relay.stats().sessions, sessions.len());
        for connection in sessions {
            connection.release(&mut relay);
        }
        assert_eq!(relay.stats().sessions, 0);
    }

    #[test]
    fn publish_and_query_round_trip() {
        let mut relay = Relay::new();
        let mut writer = open(&mut relay, 0);
        let mut reader = open(&mut relay, 0);
        let event = validation_event();
        let id = "31f288de23b658ab23d5ace91e97d883e9f730dc4750b5ecf34033768028088f";
        let live = format!(r#"["REQ","live",{{"ids":["{id}"]}}]"#);
        assert_eq!(
            texts(&feed(
                &mut reader,
                &mut relay,
                &client_frame(1, live.as_bytes()),
                0
            )),
            [r#"["EOSE","live"]"#]
        );

        let publish = format!(r#"["EVENT",{event}]"#);
        let sent = feed(
            &mut writer,
            &mut relay,
            &client_frame(1, publish.as_bytes()),
            0,
        );
        assert_eq!(texts(&sent), [format!(r#"["OK","{id}",true,""]"#)]);
        let [delivered] = texts(&drain(&mut reader, &mut relay)).try_into().unwrap();
        assert!(delivered.starts_with(r#"["EVENT","live",{"id":""#) && delivered.contains(id));

        let history = format!(r#"["REQ","h",{{"ids":["{id}"]}}]"#);
        let replies = texts(&feed(
            &mut writer,
            &mut relay,
            &client_frame(1, history.as_bytes()),
            0,
        ));
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0], delivered.replace(r#""live""#, r#""h""#));
        assert_eq!(replies[1], r#"["EOSE","h"]"#);

        // An event dated more than 15 minutes ahead of the relay clock is refused.
        let mut early = Connection::new(0);
        feed(&mut early, &mut relay, UPGRADE, 0);
        let used = early.receive(
            &mut relay,
            &client_frame(1, publish.as_bytes()),
            0,
            NOW - 15 * 60 - 1,
        );
        assert_eq!(used, client_frame(1, publish.as_bytes()).len());
        let [reply] = texts(&drain(&mut early, &mut relay)).try_into().unwrap();
        assert!(reply.starts_with(&format!(r#"["OK","{id}",false,"invalid: created_at"#)));
    }

    #[test]
    fn oversized_commands_are_correlated_and_the_connection_remains_open() {
        use nostrwire::RelayMessage;

        let mut relay = Relay::new();
        let mut connection = open(&mut relay, 0);
        let mut send = |text: &str| {
            let replies = texts(&feed(
                &mut connection,
                &mut relay,
                &client_frame(1, text.as_bytes()),
                0,
            ));
            assert!(!connection.is_closed());
            let [reply] = replies.as_slice() else {
                panic!("expected one reply")
            };
            RelayMessage::parse(reply).unwrap()
        };
        let mut publish = format!(r#"["EVENT",{}]"#, validation_event());
        publish.extend(core::iter::repeat_n(' ', 64 * 1024 - publish.len()));
        let id = nostrwire::hex::decode(
            "31f288de23b658ab23d5ace91e97d883e9f730dc4750b5ecf34033768028088f",
        )
        .unwrap();
        assert!(
            matches!(send(&publish), RelayMessage::Ok {id: got, accepted: true, ..} if got == id)
        );
        publish.push(' ');
        assert!(
            matches!(send(&publish), RelayMessage::Ok {id: got, accepted: false, message, ..} if got == id && message.starts_with("invalid:"))
        );

        let filters = [r#"{"limit":0}"#; 200].join(",");
        assert!(
            matches!(send(&format!(r#"["REQ","s",{filters}]"#)), RelayMessage::Eose {subscription, ..} if subscription == "s")
        );
        assert!(
            matches!(send(&format!(r#"["REQ","s",{filters},{{}}]"#)), RelayMessage::Closed {subscription, message, ..} if subscription == "s" && message == "invalid: too many filters")
        );
        assert!(
            matches!(send(r#"["REQ","next",{"limit":0}]"#), RelayMessage::Eose {subscription, ..} if subscription == "next")
        );
        assert!(matches!(
            send(&format!(r#"["COUNT","next",{filters},{{}}]"#)),
            RelayMessage::Notice(_)
        ));
        assert_eq!(relay.stats().subscriptions, 1);
    }

    #[test]
    fn websocket_limit_applies_across_fragments() {
        let mut relay = Relay::new();
        let mut connection = open(&mut relay, 0);
        let mut text = br#"["CLOSE","s"]"#.to_vec();
        text.resize(MAX_MESSAGE_BYTES, b' ');
        assert!(feed(&mut connection, &mut relay, &client_frame(1, &text), 0).is_empty());
        assert!(!connection.is_closed());
        let first = super::client_frame(0x01, &text);
        assert!(feed(&mut connection, &mut relay, &first, 0).is_empty());
        let sent = feed(
            &mut connection,
            &mut relay,
            &super::client_frame(0x80, b" "),
            0,
        );
        assert_eq!(close_code(&sent), 1009);
    }

    #[test]
    fn close_frames() {
        let mut relay = Relay::new();
        let mut connection = open(&mut relay, 0);
        let sent = feed(
            &mut connection,
            &mut relay,
            &client_frame(8, &1000u16.to_be_bytes()),
            0,
        );
        assert_eq!(server_frames(&sent), [(8, 1000u16.to_be_bytes().to_vec())]);
        assert!(connection.is_closed());

        let mut connection = open(&mut relay, 0);
        let sent = feed(&mut connection, &mut relay, &client_frame(2, b"binary"), 0);
        assert_eq!(close_code(&sent), 1003);
        assert!(connection.is_closed());
    }

    #[test]
    fn idle_session_is_pinged_and_closed_without_pong() {
        let mut relay = Relay::new();
        let mut connection = open(&mut relay, 1000);
        assert_eq!(connection.poll_timeout(), Some(61_000));
        connection.handle_timeout(60_999);
        assert!(drain(&mut connection, &mut relay).is_empty());

        connection.handle_timeout(61_000);
        let sent = drain(&mut connection, &mut relay);
        assert_eq!(server_frames(&sent), [(9, 1u32.to_be_bytes().to_vec())]);
        feed(
            &mut connection,
            &mut relay,
            &client_frame(10, &1u32.to_be_bytes()),
            61_010,
        );
        connection.handle_timeout(121_000);
        let sent = drain(&mut connection, &mut relay);
        assert_eq!(server_frames(&sent), [(9, 2u32.to_be_bytes().to_vec())]);
        assert!(!connection.is_closed());

        // A stale Pong does not acknowledge the second Ping or trigger a reply.
        let sent = feed(
            &mut connection,
            &mut relay,
            &client_frame(10, &1u32.to_be_bytes()),
            121_010,
        );
        assert!(sent.is_empty());
        connection.handle_timeout(181_000);
        let sent = drain(&mut connection, &mut relay);
        assert_eq!(close_code(&sent), 1001);
        assert!(connection.is_closed());
        connection.release(&mut relay);
    }

    // Opens a session whose output holds one EOSE that the transport has not sent.
    fn open_with_pending_output(relay: &mut Relay) -> (Connection, Vec<u8>) {
        let mut connection = open(relay, 0);
        let req = client_frame(1, br#"["REQ","s",{"ids":[]}]"#);
        assert_eq!(connection.receive(relay, &req, 0, NOW), req.len());
        let pending = connection.output(relay).to_vec();
        assert_eq!(texts(&pending), [r#"["EOSE","s"]"#]);
        (connection, pending)
    }

    #[test]
    fn pings_while_output_waits_leave_one_pong() {
        let mut relay = Relay::new();
        let (mut connection, pending) = open_with_pending_output(&mut relay);
        for n in 0..1000u32 {
            let ping = client_frame(9, &n.to_be_bytes());
            assert_eq!(connection.receive(&mut relay, &ping, 0, NOW), ping.len());
            assert_eq!(connection.output(&mut relay), pending);
        }
        // Half a frame has gone out when the next ping arrives; the pong follows that frame.
        connection.consume(3);
        let ping = client_frame(9, b"last");
        connection.receive(&mut relay, &ping, 0, NOW);
        let mut sent = pending[..3].to_vec();
        sent.extend(drain(&mut connection, &mut relay));
        assert_eq!(
            server_frames(&sent),
            [(1, br#"["EOSE","s"]"#.to_vec()), (10, b"last".to_vec())]
        );

        // Pings read before any output is taken also get one pong, for the latest of them.
        let mut connection = open(&mut relay, 0);
        for payload in [b"a", b"b", b"c"] {
            connection.receive(&mut relay, &client_frame(9, payload), 0, NOW);
        }
        let sent = drain(&mut connection, &mut relay);
        assert_eq!(server_frames(&sent), [(10, b"c".to_vec())]);
    }

    #[test]
    fn blind_pongs_while_output_waits_leave_one_ping() {
        let mut relay = Relay::new();
        let (mut connection, pending) = open_with_pending_output(&mut relay);
        // The peer guesses each ping's payload and answers it without reading.
        for n in 1..=10u32 {
            connection.handle_timeout(n as u64 * 60_000);
            let pong = client_frame(10, &n.to_be_bytes());
            connection.receive(&mut relay, &pong, n as u64 * 60_000 + 1, NOW);
            assert_eq!(connection.output(&mut relay), pending);
        }
        assert!(!connection.is_closed());
        connection.consume(pending.len());
        let sent = drain(&mut connection, &mut relay);
        assert_eq!(server_frames(&sent), [(9, 10u32.to_be_bytes().to_vec())]);
    }
}
