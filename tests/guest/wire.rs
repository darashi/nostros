use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use tungstenite::protocol::frame::{
    CloseFrame, Frame,
    coding::{CloseCode, Data, OpCode},
};
use tungstenite::{Error, HandshakeError, Message, WebSocket};

use crate::Guest;

pub type Ws = WebSocket<TcpStream>;

fn tcp(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub fn try_connect(guest: &Guest) -> Result<Ws, Error> {
    let stream = tcp(guest.addr, Duration::from_secs(10))?;
    match tungstenite::client(guest.url(), stream) {
        Ok((ws, _)) => Ok(ws),
        Err(HandshakeError::Failure(err)) => Err(err),
        Err(HandshakeError::Interrupted(_)) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "WebSocket handshake timed out").into())
        }
    }
}

pub fn connect(guest: &Guest) -> Ws {
    try_connect(guest).expect("WebSocket handshake failed")
}

pub fn send(ws: &mut Ws, message: Value) {
    ws.send(Message::text(message.to_string())).unwrap();
}

pub fn receive(ws: &mut Ws) -> Value {
    loop {
        match ws.read().expect("expected a Nostr text message") {
            Message::Text(text) => return serde_json::from_str(&text).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("expected a Nostr text message, got {other:?}"),
        }
    }
}

pub fn assert_reason(reason: &Value) {
    let (prefix, message) = reason.as_str().unwrap().split_once(": ").unwrap();
    assert!(
        !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
        "{reason}"
    );
    assert!(!message.is_empty(), "{reason}");
}

pub fn publish(ws: &mut Ws, event: &Value, expected: Option<bool>) -> String {
    send(ws, json!(["EVENT", event]));
    let reply = receive(ws);
    let fields = reply.as_array().unwrap();
    assert!(matches!(fields.len(), 4 | 5), "{reply}");
    assert_eq!(reply[0], "OK");
    assert_eq!(reply[1], event["id"]);
    let accepted = reply[2].as_bool().unwrap();
    if let Some(expected) = expected {
        assert_eq!(accepted, expected, "{reply}");
    }
    if !accepted {
        assert_reason(&reply[3]);
    }
    reply[3].as_str().unwrap().to_owned()
}

pub fn subscribe(ws: &mut Ws, id: &str, filters: &[Value]) -> Vec<Value> {
    let mut req = vec![json!("REQ"), json!(id)];
    req.extend_from_slice(filters);
    send(ws, Value::Array(req));
    let mut events = Vec::new();
    loop {
        let mut reply = receive(ws);
        if reply == json!(["EOSE", id]) {
            return events;
        }
        assert_eq!(reply.as_array().unwrap().len(), 3, "{reply}");
        assert_eq!(reply[0], "EVENT");
        assert_eq!(reply[1], id);
        events.push(reply[2].take());
    }
}

pub fn fragment(ws: &mut Ws, text: &str, first: bool, final_frame: bool) {
    let opcode = if first { Data::Text } else { Data::Continue };
    let frame = Frame::message(text.to_owned(), OpCode::Data(opcode), final_frame);
    ws.send(Message::Frame(frame)).unwrap();
}

fn assert_close_code(ws: &mut Ws, expected: CloseCode) {
    match ws.read().unwrap() {
        Message::Close(Some(frame)) => assert_eq!(frame.code, expected),
        other => panic!("expected close code {expected}, got {other:?}"),
    }
}

pub fn close(ws: &mut Ws) {
    ws.close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: "".into(),
    }))
    .unwrap();
    assert_close_code(ws, CloseCode::Normal);
    assert!(matches!(ws.read(), Err(Error::ConnectionClosed)));
}

pub fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> io::Result<(u16, Vec<u8>)> {
    let mut stream = tcp(addr, Duration::from_secs(2))?;
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n")?;
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    stream.write_all(b"\r\n")?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP response");
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(invalid)?;
    let status = std::str::from_utf8(&response[..end])
        .ok()
        .and_then(|head| {
            head.lines()
                .next()?
                .split_ascii_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .ok_or_else(invalid)?;
    Ok((status, response.split_off(end + 4)))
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
    ws.send(Message::Ping(ping.into())).unwrap();
    assert_eq!(ws.read().unwrap(), Message::Pong(ping.into()));
    fragment(&mut ws, r#"["REQ","#, true, false);
    fragment(&mut ws, r#""fragmented",{"limit":0}]"#, false, true);
    assert_eq!(receive(&mut ws), json!(["EOSE", "fragmented"]));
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

    for (message, code) in [
        (
            Message::binary(b"binary".as_slice()),
            CloseCode::Unsupported,
        ),
        (Message::text("x".repeat(64 * 1024 + 1)), CloseCode::Size),
    ] {
        let mut ws = connect(&guest);
        ws.send(message).unwrap();
        assert_close_code(&mut ws, code);
    }
}
