//! Server-side WebSocket handshake and incremental frame codec for the relay.

use alloc::{format, string::String, vec::Vec};
use core::net::Ipv6Addr;

use crate::crypto::sha1;

const MAX_MESSAGE: usize = 256 * 1024;
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        for (i, digit) in [
            a >> 2,
            (a << 4 | b >> 4) & 63,
            (b << 2 | c >> 6) & 63,
            c & 63,
        ]
        .into_iter()
        .enumerate()
        {
            out.push(if i > chunk.len() {
                '='
            } else {
                BASE64[digit as usize] as char
            });
        }
    }
    out
}

fn valid_key(data: &[u8]) -> bool {
    data.len() == 24
        && data.ends_with(b"==")
        && data[..21].iter().all(|c| BASE64.contains(c))
        && matches!(data[21], b'A' | b'Q' | b'g' | b'w')
}

fn has_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|&b| b == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token))
}

pub fn requested(head: &[u8]) -> bool {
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

fn valid_host(host: &[u8]) -> bool {
    let port = if let Some(ip) = host.strip_prefix(b"[") {
        let Some(end) = ip.iter().position(|&b| b == b']') else {
            return false;
        };
        if !core::str::from_utf8(&ip[..end]).is_ok_and(|addr| addr.parse::<Ipv6Addr>().is_ok()) {
            return false;
        }
        &ip[end + 1..]
    } else {
        let end = host.iter().position(|&b| b == b':').unwrap_or(host.len());
        if end == 0 {
            return false;
        }
        let mut name = host[..end].iter().copied();
        while let Some(b) = name.next() {
            if b == b'%' {
                if !(0..2).all(|_| name.next().is_some_and(|b| b.is_ascii_hexdigit())) {
                    return false;
                }
            } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=".contains(&b) {
                return false;
            }
        }
        &host[end..]
    };
    port.is_empty()
        || port
            .strip_prefix(b":")
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
}

#[derive(Debug, Eq, PartialEq)]
pub enum HandshakeError {
    BadRequest,
    Version,
}

fn set_once<'a>(slot: &mut Option<&'a [u8]>, value: &'a [u8]) -> Result<(), HandshakeError> {
    if slot.replace(value).is_some() {
        return Err(HandshakeError::BadRequest);
    }
    Ok(())
}

// The HTTP router has already selected GET / and bounded the complete request head.
pub fn handshake(head: &[u8]) -> Result<String, HandshakeError> {
    use HandshakeError::{BadRequest, Version};

    let mut lines = head
        .strip_suffix(b"\r\n")
        .ok_or(BadRequest)?
        .split_inclusive(|&b| b == b'\n');
    let line = lines
        .next()
        .and_then(|line| line.strip_suffix(b"\r\n"))
        .ok_or(BadRequest)?;
    let mut parts = line.split(|&b| b == b' ');
    if !matches!((parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(b"GET"), Some(target), Some(b"HTTP/1.1"), None) if target.iter().all(u8::is_ascii_graphic))
    {
        return Err(BadRequest);
    }

    let (mut connection, mut upgrade) = (false, false);
    let (mut host, mut length, mut key, mut version) = (None, None, None, None);
    for line in lines {
        let (name, raw) = line
            .strip_suffix(b"\r\n")
            .and_then(field)
            .ok_or(BadRequest)?;
        if name.is_empty()
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
            || raw.iter().any(|&b| b < 32 && b != b'\t' || b == 127)
        {
            return Err(BadRequest);
        }
        let value = raw.trim_ascii();
        if name.eq_ignore_ascii_case(b"Connection") {
            connection |= has_token(value, b"upgrade");
        } else if name.eq_ignore_ascii_case(b"Upgrade") {
            upgrade |= has_token(value, b"websocket");
        } else if name.eq_ignore_ascii_case(b"Host") {
            set_once(&mut host, value)?;
        } else if name.eq_ignore_ascii_case(b"Content-Length") {
            set_once(&mut length, value)?;
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Version") {
            set_once(&mut version, value)?;
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Key") {
            set_once(&mut key, value)?;
        } else if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            return Err(BadRequest);
        }
    }
    if !host.is_some_and(valid_host)
        || !connection
        || !upgrade
        || !matches!(length, None | Some(b"0"))
    {
        return Err(BadRequest);
    }
    if version != Some(b"13".as_slice()) {
        return Err(Version);
    }
    let key = key.filter(|key| valid_key(key)).ok_or(BadRequest)?;
    let mut challenge = [0; 60];
    challenge[..24].copy_from_slice(key);
    challenge[24..].copy_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    Ok(format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        base64(&sha1(&challenge))
    ))
}

#[derive(Debug, Eq, PartialEq)]
pub enum Message {
    Text(String),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Vec<u8>),
}

#[derive(Debug, Eq, PartialEq)]
pub struct ProtocolError {
    code: u16,
    reason: &'static str,
}

impl ProtocolError {
    pub fn new(code: u16, reason: &'static str) -> Self {
        Self { code, reason }
    }

    pub fn close_frame(&self) -> Vec<u8> {
        let payload = [&self.code.to_be_bytes()[..], self.reason.as_bytes()].concat();
        frame(8, &payload)
    }
}

fn validate_close(payload: &[u8]) -> Result<(), ProtocolError> {
    if payload.is_empty() {
        return Ok(());
    }
    let [a, b, reason @ ..] = payload else {
        return Err(ProtocolError::new(1002, "truncated close code"));
    };
    if !matches!(u16::from_be_bytes([*a,*b]), 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return Err(ProtocolError::new(1002, "invalid close code"));
    }
    core::str::from_utf8(reason).map_err(|_| ProtocolError::new(1007, "invalid close reason"))?;
    Ok(())
}

// Transfer at most the missing bytes, leaving the next field or frame in input.
fn fill(buffer: &mut Vec<u8>, size: usize, input: &mut &[u8]) -> bool {
    let count = size.saturating_sub(buffer.len()).min(input.len());
    let (part, rest) = input.split_at(count);
    buffer.extend_from_slice(part);
    *input = rest;
    buffer.len() >= size
}

fn unmask(data: &mut [u8], mask: [u8; 4]) {
    let (chunks, tail) = data.as_chunks_mut::<4>();
    let word = u32::from_ne_bytes(mask);
    for chunk in chunks {
        *chunk = (u32::from_ne_bytes(*chunk) ^ word).to_ne_bytes();
    }
    for (byte, key) in tail.iter_mut().zip(mask) {
        *byte ^= key;
    }
}

#[derive(Default)]
pub struct Frames {
    header: Vec<u8>,
    payload: Vec<u8>,
    fragmented: Option<Vec<u8>>,
}

impl Frames {
    pub fn receive(&mut self, input: &mut &[u8]) -> Result<Option<Message>, ProtocolError> {
        loop {
            if !fill(&mut self.header, 2, input) {
                return Ok(None);
            }
            let first = self.header[0];
            let second = self.header[1];
            let fin = first & 0x80 != 0;
            let opcode = first & 15;
            let short_len = second & 0x7f;
            if first & 0x70 != 0 || second & 0x80 == 0 {
                return Err(ProtocolError::new(
                    1002,
                    "invalid flags or missing client mask",
                ));
            }
            match opcode {
                0 if self.fragmented.is_none() => {
                    return Err(ProtocolError::new(1002, "unexpected continuation"));
                }
                1 | 2 if self.fragmented.is_some() => {
                    return Err(ProtocolError::new(1002, "expected continuation"));
                }
                2 => return Err(ProtocolError::new(1003, "expected a text message")),
                8..=10 if !fin || short_len > 125 => {
                    return Err(ProtocolError::new(1002, "invalid control frame"));
                }
                0 | 1 | 8..=10 => {}
                _ => return Err(ProtocolError::new(1002, "reserved opcode")),
            }

            let mask_start = match short_len {
                126 => 4,
                127 => 10,
                _ => 2,
            };
            if !fill(&mut self.header, mask_start, input) {
                return Ok(None);
            }
            let len = match short_len {
                126 => {
                    let n = u16::from_be_bytes(self.header[2..4].try_into().unwrap());
                    if n < 126 {
                        return Err(ProtocolError::new(1002, "nonminimal frame length"));
                    }
                    u64::from(n)
                }
                127 => {
                    let n = u64::from_be_bytes(self.header[2..10].try_into().unwrap());
                    if !(65536..=i64::MAX as u64).contains(&n) {
                        return Err(ProtocolError::new(1002, "invalid frame length"));
                    }
                    n
                }
                n => u64::from(n),
            };
            let used = if opcode == 0 {
                self.fragmented.as_ref().map_or(0, Vec::len)
            } else {
                0
            };
            if len > MAX_MESSAGE.saturating_sub(used) as u64 {
                return Err(ProtocolError::new(1009, "message too large"));
            }
            if !fill(&mut self.header, mask_start + 4, input)
                || !fill(&mut self.payload, len as usize, input)
            {
                return Ok(None);
            }
            let mut data = core::mem::take(&mut self.payload);
            unmask(&mut data, *self.header.last_chunk().unwrap());
            self.header.clear();
            match opcode {
                8 => {
                    validate_close(&data)?;
                    return Ok(Some(Message::Close(data)));
                }
                9 => return Ok(Some(Message::Ping(data))),
                10 => return Ok(Some(Message::Pong(data))),
                0 => {
                    self.fragmented.as_mut().unwrap().extend_from_slice(&data);
                    if !fin {
                        continue;
                    }
                    data = self.fragmented.take().unwrap();
                }
                _ if !fin => {
                    self.fragmented = Some(data);
                    continue;
                }
                _ => {}
            }
            let text =
                String::from_utf8(data).map_err(|_| ProtocolError::new(1007, "invalid UTF-8"))?;
            return Ok(Some(Message::Text(text)));
        }
    }
}

pub fn frame(opcode: u8, data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(data.len() + 10);
    frame.push(0x80 | opcode);
    match data.len() {
        n @ 0..=125 => frame.push(n as u8),
        n @ 126..=65535 => {
            frame.push(126);
            frame.extend((n as u16).to_be_bytes());
        }
        n => {
            frame.push(127);
            frame.extend((n as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(data);
    frame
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

    const REQUEST: &str = "GET /?relay HTTP/1.1\r\nHost: [::1]:80\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    #[test]
    fn opening_handshake() {
        assert!(requested(REQUEST.as_bytes()));
        assert!(!requested(
            b"GET / HTTP/1.1\r\nConnection: keep-alive\r\n\r\n"
        ));
        let response = handshake(REQUEST.as_bytes()).unwrap();
        assert!(response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(response.contains("\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));

        for bad in [
            REQUEST.replace("1.1", "1.0"),
            REQUEST.replace("[::1]:80", ""),
            REQUEST.replace("[::1]:80", ":80"),
            REQUEST.replace("[::1]:80", "example.org:bad"),
            REQUEST.replace("[::1]:80", "example.org\r\nHost: example.org"),
            REQUEST.replace("Host:", "Host :"),
            REQUEST.replace("Host: [::1]:80\r\n", ""),
            REQUEST.replace("\r\nConnection:", "\nConnection:"),
            REQUEST.replace("Upgrade: WebSocket", "Upgrade: ws"),
            REQUEST.replace("keep-alive, Upgrade", "keep-alive"),
            REQUEST.replace("ZQ==", "ZR=="),
            REQUEST.replace("Host:", "Sec-WebSocket-Key: a\r\nHost:"),
            REQUEST.replace("Version: 13", "Version: 13\r\nSec-WebSocket-Version: 13"),
            REQUEST.replace("Host:", "Content-Length: 1\r\nHost:"),
            REQUEST.replace("Host:", "Content-Length: 0\r\nContent-Length: 0\r\nHost:"),
            REQUEST.replace("Host:", "Transfer-Encoding: chunked\r\nHost:"),
        ] {
            assert_eq!(
                handshake(bad.as_bytes()),
                Err(HandshakeError::BadRequest),
                "{bad}"
            );
        }
        for bad in [
            REQUEST.replace("Version: 13", "Version: 12"),
            REQUEST.replace("Sec-WebSocket-Version: 13\r\n", ""),
        ] {
            assert_eq!(handshake(bad.as_bytes()), Err(HandshakeError::Version));
        }
    }

    #[test]
    fn fragmented_text_and_control_frames_at_every_split() {
        let text = "雪".as_bytes();
        let bytes = [
            client_frame(0x01, &text[..1]),
            client_frame(0x89, b"ping"),
            client_frame(0x8a, b"pong"),
            client_frame(0x80, &text[1..]),
            client_frame(0x81, b"next"),
            client_frame(0x88, b"\x03\xe8"),
        ]
        .concat();
        for split in 0..=bytes.len() {
            let mut frames = Frames::default();
            let mut messages = Vec::new();
            for mut part in [&bytes[..split], &bytes[split..]] {
                while let Some(message) = frames.receive(&mut part).unwrap() {
                    messages.push(message);
                }
                assert!(part.is_empty());
            }
            assert_eq!(
                messages,
                [
                    Message::Ping(b"ping".to_vec()),
                    Message::Pong(b"pong".to_vec()),
                    Message::Text("雪".into()),
                    Message::Text("next".into()),
                    Message::Close(vec![3, 232])
                ],
                "split at {split}"
            );
        }
    }

    #[test]
    fn frame_length_boundaries() {
        for size in [0, 125, 126, 65535, MAX_MESSAGE] {
            let text = "x".repeat(size);
            let bytes = client_frame(0x81, text.as_bytes());
            let mut frames = Frames::default();
            let mut msg = None;
            for mut chunk in bytes.chunks(37) {
                msg = frames.receive(&mut chunk).unwrap();
                assert!(chunk.is_empty());
            }
            assert_eq!(msg, Some(Message::Text(text.clone())));
            let server = frame(1, text.as_bytes());
            let header = server.len() - size;
            assert_eq!(server[0], 0x81);
            assert_eq!(server[1], bytes[1] & 127);
            assert_eq!(server[2..header], bytes[2..header]);
            assert_eq!(&server[header..], text.as_bytes());
        }
    }

    #[test]
    fn close_codes_for_invalid_frames_and_oversized_fragments() {
        for (data, code) in [
            (vec![0x81, 0], 1002),
            (vec![0xc1, 0x80], 1002),
            (vec![0x81, 0xfe, 0, 125], 1002),
            ([&[0x81, 0xff][..], &125u64.to_be_bytes()].concat(), 1002),
            ([&[0x81, 0xff][..], &u64::MAX.to_be_bytes()].concat(), 1002),
            (client_frame(0x80, b""), 1002),
            (client_frame(0x82, b"binary"), 1003),
            (client_frame(0x09, b"ping"), 1002),
            (vec![0x89, 0xfe], 1002),
            (client_frame(0x83, b""), 1002),
            (client_frame(0x81, &[255]), 1007),
            (client_frame(0x88, &[1]), 1002),
            (client_frame(0x88, &1006u16.to_be_bytes()), 1002),
            (client_frame(0x88, &[3, 232, 255]), 1007),
            (
                [client_frame(0x01, b"hello"), client_frame(0x81, b"")].concat(),
                1002,
            ),
            (
                [
                    client_frame(0x01, &vec![b'a'; MAX_MESSAGE]),
                    client_frame(0x80, b"!"),
                ]
                .concat(),
                1009,
            ),
            (
                [&[0x81, 0xff][..], &(MAX_MESSAGE as u64 + 1).to_be_bytes()].concat(),
                1009,
            ),
        ] {
            let error = Frames::default().receive(&mut &data[..]).unwrap_err();
            assert_eq!(error.code, code);
            let close = error.close_frame();
            assert_eq!(close[0], 0x88);
            assert_eq!(&close[2..4], &code.to_be_bytes());
            assert_eq!(&close[4..], error.reason.as_bytes());
        }
    }
}
