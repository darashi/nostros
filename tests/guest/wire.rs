use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::FromRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::Guest;
use crate::fixture::{Event, array, quoted, string};

#[derive(Debug)]
pub struct Ws {
    socket: BufReader<TcpStream>,
    random: File,
}

impl Ws {
    fn send_frame(&mut self, opcode: u8, fin: bool, payload: &[u8]) {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(opcode | if fin { 0x80 } else { 0 });
        match payload.len() {
            len @ 0..=125 => frame.push(0x80 | len as u8),
            len @ 126..=65535 => {
                frame.push(0xfe);
                frame.extend((len as u16).to_be_bytes());
            }
            len => {
                frame.push(0xff);
                frame.extend((len as u64).to_be_bytes());
            }
        }
        let mut mask = [0; 4];
        self.random.read_exact(&mut mask).unwrap();
        frame.extend(mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.socket.get_mut().write_all(&frame).unwrap();
    }

    fn read_frame(&mut self) -> (u8, bool, Vec<u8>) {
        let mut head = [0; 2];
        self.socket
            .read_exact(&mut head)
            .expect("read WebSocket frame");
        assert_eq!(head[0] & 0x70, 0, "reserved bits in server frame");
        assert_eq!(head[1] & 0x80, 0, "masked server frame");
        let len = match head[1] {
            126 => {
                let mut n = [0; 2];
                self.socket.read_exact(&mut n).unwrap();
                let n = u16::from_be_bytes(n);
                assert!(n >= 126);
                u64::from(n)
            }
            127 => {
                let mut n = [0; 8];
                self.socket.read_exact(&mut n).unwrap();
                let n = u64::from_be_bytes(n);
                assert!(n > 65535);
                n
            }
            len => u64::from(len),
        };
        assert!(len <= 1024 * 1024, "oversized server frame");
        let opcode = head[0] & 0x0f;
        let fin = head[0] & 0x80 != 0;
        assert!(opcode < 8 || (fin && len <= 125), "invalid control frame");
        let mut payload = vec![0; len as usize];
        self.socket.read_exact(&mut payload).unwrap();
        (opcode, fin, payload)
    }
}

fn tcp(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

fn response_head(socket: &mut impl BufRead) -> io::Result<(u16, BTreeMap<String, String>)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP response");
    let mut line = String::new();
    socket.read_line(&mut line)?;
    let status = line
        .strip_prefix("HTTP/1.1 ")
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .ok_or_else(invalid)?;
    let mut headers = BTreeMap::new();
    loop {
        line.clear();
        socket.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    Ok((status, headers))
}

/// Opens a TCP connection whose receive buffer is set to `bytes` before the handshake, so the
/// window it advertises stays that small. `std` has no setter for it.
fn tcp_with_receive_buffer(addr: SocketAddr, bytes: i32) -> io::Result<TcpStream> {
    #[repr(C)]
    struct SockaddrIn {
        family: u16,
        port: [u8; 2],
        addr: [u8; 4],
        zero: [u8; 8],
    }
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn setsockopt(fd: i32, level: i32, name: i32, value: *const i32, len: u32) -> i32;
        fn connect(fd: i32, addr: *const SockaddrIn, len: u32) -> i32;
    }
    const AF_INET: i32 = 2;
    const SOCK_STREAM: i32 = 1;
    const SOCK_CLOEXEC: i32 = 0o2000000;
    const SOL_SOCKET: i32 = 1;
    const SO_RCVBUF: i32 = 8;
    let SocketAddr::V4(addr) = addr else {
        panic!("expected an IPv4 address");
    };
    let check = |result: i32| match result {
        0.. => Ok(result),
        _ => Err(io::Error::last_os_error()),
    };
    let fd = check(unsafe { socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) })?;
    // The stream owns the descriptor from here on, so an error below closes it.
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    let size = size_of::<i32>() as u32;
    check(unsafe { setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, size) })?;
    let remote = SockaddrIn {
        family: AF_INET as u16,
        port: addr.port().to_be_bytes(),
        addr: addr.ip().octets(),
        zero: [0; 8],
    };
    let size = size_of::<SockaddrIn>() as u32;
    check(unsafe { connect(fd, &remote, size) })?;
    let timeout = Some(Duration::from_secs(10));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub fn try_connect(guest: &Guest) -> Result<Ws, u16> {
    handshake(
        guest.addr,
        tcp(guest.addr, Duration::from_secs(10)).unwrap(),
    )
}

/// Connects to the relay at `addr`, such as a guest's IPv6 forward.
pub fn connect_to(addr: SocketAddr) -> Ws {
    let stream = tcp(addr, Duration::from_secs(10)).unwrap();
    handshake(addr, stream).expect("WebSocket handshake failed")
}

pub fn connect(guest: &Guest) -> Ws {
    try_connect(guest).expect("WebSocket handshake failed")
}

/// Connects with a receive buffer of `bytes`, which keeps the client's TCP window small.
pub fn connect_with_receive_buffer(guest: &Guest, bytes: i32) -> Ws {
    let stream = tcp_with_receive_buffer(guest.addr, bytes).unwrap();
    handshake(guest.addr, stream).expect("WebSocket handshake failed")
}

fn handshake(addr: SocketAddr, stream: TcpStream) -> Result<Ws, u16> {
    // Fixed challenge/response pairs verify the upgrade independently of the guest's hash code.
    const CHALLENGES: [(&str, &str); 2] = [
        ("dGhlIHNhbXBsZSBub25jZQ==", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        ("AAECAwQFBgcICQoLDA0ODw==", "Bz3qJYTGdOe8gUSpLosEdiLKDrk="),
    ];
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let (key, accept) = CHALLENGES[NEXT.fetch_add(1, Ordering::Relaxed) % CHALLENGES.len()];
    let mut socket = BufReader::new(stream);
    write!(socket.get_mut(), "GET / HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n", addr).unwrap();
    let (status, headers) = response_head(&mut socket).unwrap();
    if status != 101 {
        return Err(status);
    }
    assert!(headers["upgrade"].eq_ignore_ascii_case("websocket"));
    assert!(
        headers["connection"]
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
    );
    assert_eq!(headers["sec-websocket-accept"], accept);
    Ok(Ws {
        socket,
        random: File::open("/dev/urandom").unwrap(),
    })
}

pub fn send(ws: &mut Ws, text: &str) {
    ws.send_frame(1, true, text.as_bytes());
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Notice(String),
    Ok(String, bool, String),
    Closed(String, String),
    Eose(String),
    Event(String, Event),
}

impl Reply {
    pub fn parse(message: &str) -> Self {
        match array(message).as_slice() {
            [r#""NOTICE""#, text] => Self::Notice(string(text)),
            [r#""OK""#, id, accepted, reason] => {
                Self::Ok(string(id), accepted.parse().unwrap(), string(reason))
            }
            [r#""CLOSED""#, sub, reason] => Self::Closed(string(sub), string(reason)),
            [r#""EOSE""#, sub] => Self::Eose(string(sub)),
            [r#""EVENT""#, sub, raw] => Self::Event(string(sub), Event::parse(raw)),
            _ => panic!("unexpected relay message: {message}"),
        }
    }
}

pub fn receive(ws: &mut Ws) -> Reply {
    Reply::parse(&receive_text(ws))
}

/// Read one relay message without parsing it, for byte-exact comparisons.
pub fn receive_text(ws: &mut Ws) -> String {
    let mut text = Vec::new();
    let mut started = false;
    loop {
        let (opcode, fin, payload) = ws.read_frame();
        match opcode {
            1 if !started => started = true,
            0 if started => {}
            9 => {
                ws.send_frame(10, true, &payload);
                continue;
            }
            10 => continue,
            _ => panic!("expected a Nostr text frame, got opcode {opcode}"),
        }
        assert!(
            text.len() + payload.len() <= 1024 * 1024,
            "oversized server message"
        );
        text.extend(payload);
        if fin {
            return String::from_utf8(text).unwrap();
        }
    }
}

pub fn assert_reason(reason: &str) {
    let (prefix, message) = reason.split_once(": ").unwrap();
    assert!(
        !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
        "{reason}"
    );
    assert!(!message.is_empty(), "{reason}");
}

pub fn publish(ws: &mut Ws, event: &Event, expected: Option<bool>) {
    send(ws, &format!(r#"["EVENT",{}]"#, event.encode()));
    let reply = receive(ws);
    let Reply::Ok(id, accepted, reason) = reply else {
        panic!("expected OK, got {reply:?}");
    };
    assert_eq!(id, string(event.field("id")));
    if let Some(expected) = expected {
        assert_eq!(accepted, expected, "{reason}");
    }
    if !accepted {
        assert_reason(&reason);
    }
}

pub fn subscribe(ws: &mut Ws, id: &str, filters: &[&str]) -> Vec<Event> {
    send(
        ws,
        &format!(r#"["REQ",{},{}]"#, quoted(id), filters.join(",")),
    );
    let mut events = Vec::new();
    loop {
        match receive(ws) {
            Reply::Eose(sub) if sub == id => return events,
            Reply::Event(sub, event) if sub == id => events.push(event),
            reply => panic!("expected event or EOSE for {id}, got {reply:?}"),
        }
    }
}

/// Reads relay messages up to the server's close frame and then the end of the stream. Returns
/// the messages and the close code.
pub fn receive_until_close(ws: &mut Ws) -> (Vec<Reply>, u16) {
    let mut replies = Vec::new();
    loop {
        match ws.read_frame() {
            (1, true, payload) => {
                replies.push(Reply::parse(std::str::from_utf8(&payload).unwrap()))
            }
            (8, true, payload) => {
                assert_eq!(ws.socket.read(&mut [0]).unwrap(), 0);
                return (replies, u16::from_be_bytes([payload[0], payload[1]]));
            }
            (opcode, fin, _) => panic!("unexpected frame: opcode {opcode}, fin {fin}"),
        }
    }
}

pub fn fragment(ws: &mut Ws, text: &str, first: bool, final_frame: bool) {
    ws.send_frame(u8::from(first), final_frame, text.as_bytes());
}

fn assert_close_code(ws: &mut Ws, expected: u16) {
    let (opcode, fin, payload) = ws.read_frame();
    assert_eq!((opcode, fin), (8, true));
    assert_eq!(
        u16::from_be_bytes(payload[..2].try_into().unwrap()),
        expected
    );
    std::str::from_utf8(&payload[2..]).unwrap();
}

pub fn close(ws: &mut Ws) {
    ws.send_frame(8, true, &1000u16.to_be_bytes());
    assert_close_code(ws, 1000);
    assert_eq!(ws.socket.read(&mut [0]).unwrap(), 0);
}

pub fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> io::Result<(u16, Vec<u8>)> {
    let mut socket = BufReader::new(tcp(addr, Duration::from_secs(2))?);
    let stream = socket.get_mut();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n")?;
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    let (status, _) = response_head(&mut socket)?;
    let mut body = Vec::new();
    socket.read_to_end(&mut body)?;
    Ok((status, body))
}
#[test]
fn listener_accepts_overlapping_http_requests() {
    // passt can accept the whole burst before the guest's HTTP header deadline.
    let guest = Guest::boot_dual_stack(crate::AUTOCONFIGURED, "");
    let mut clients: Vec<_> = [guest.addr, guest.addr6.unwrap()]
        .into_iter()
        .cycle()
        .take(64)
        .map(|addr| {
            let mut client = tcp(addr, Duration::from_secs(10)).unwrap();
            client.write_all(b"GET / HTTP/1.1\r\n").unwrap();
            client
        })
        .collect();
    for client in &mut clients {
        client.write_all(b"\r\n").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
    }
    for client in clients {
        let mut response = BufReader::new(client);
        assert_eq!(response_head(&mut response).unwrap().0, 200);
        let mut body = String::new();
        response.read_to_string(&mut body).unwrap();
        assert_eq!(body, "Hello, world!\n");
    }
}

#[test]
fn transport() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    assert_eq!(
        request(guest.addr, "GET", "/", &[]).unwrap(),
        (200, b"Hello, world!\n".to_vec())
    );
    assert_eq!(
        request(guest.addr, "HEAD", "/", &[]).unwrap(),
        (200, vec![])
    );
    assert_eq!(
        request(guest.addr, "GET", "/missing", &[]).unwrap(),
        (404, vec![])
    );
    // An idle WebSocket must outlive the HTTP header timeout.
    thread::sleep(Duration::from_millis(3200));
    let ping = b"hello".as_slice();
    ws.send_frame(9, true, ping);
    assert_eq!(ws.read_frame(), (10, true, ping.to_vec()));
    fragment(&mut ws, r#"["REQ","#, true, false);
    fragment(&mut ws, r#""fragmented",{"limit":0}]"#, false, true);
    assert_eq!(receive(&mut ws), Reply::Eose("fragmented".into()));
    close(&mut ws);

    let mut headers = [
        ("Connection", "Upgrade"),
        ("Upgrade", "websocket"),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Key", "invalid"),
    ];
    assert_eq!(
        request(guest.addr, "GET", "/", &headers).unwrap(),
        (400, vec![])
    );
    assert_eq!(
        request(guest.addr, "GET", "/missing", &headers).unwrap(),
        (404, vec![])
    );
    headers[2].1 = "12";
    headers[3].1 = "dGhlIHNhbXBsZSBub25jZQ==";
    assert_eq!(
        request(guest.addr, "GET", "/", &headers).unwrap(),
        (426, vec![])
    );

    for (opcode, payload, code) in [
        (2, b"binary".to_vec(), 1003),
        (1, vec![b'x'; 64 * 1024 + 1], 1009),
    ] {
        let mut ws = connect(&guest);
        ws.send_frame(opcode, true, &payload);
        assert_close_code(&mut ws, code);
    }
}
