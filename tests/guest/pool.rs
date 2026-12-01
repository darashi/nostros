use std::thread;
use std::time::Duration;

use crate::Guest;
use crate::fixture::signed;
use crate::wire::{
    Reply, connect, connect_with_receive_buffer, publish, receive, receive_until_close, request,
    send, subscribe, try_connect,
};

#[test]
fn back_to_back_requests() {
    let guest = Guest::boot();
    // Closed connections in TIME-WAIT must leave room for new requests.
    for n in 0..200 {
        assert_eq!(
            request(guest.addr, "GET", "/", &[]).unwrap(),
            (200, b"Hello, world!\n".to_vec()),
            "request {n}"
        );
    }
}

#[test]
fn slow_reader_receives_its_whole_history() {
    let guest = Guest::boot();
    let history: Vec<_> = (0..40)
        .map(|n| signed(1, 1_700_000_000 + n, &format!("{n} {}", "x".repeat(40_000))))
        .collect();
    let mut writer = connect(&guest);
    for event in &history {
        publish(&mut writer, event, Some(true));
    }
    // History arrives newest first.
    let expected: Vec<_> = history.iter().rev().map(|e| e.field("id")).collect();

    // Four copies of the history make about 6.4 MB, more than the guest, QEMU and the host
    // buffer for one socket. Each request follows the previous EOSE, since one copy of about
    // 1.6 MB is most of what the relay queues for a connection at a time.
    let mut reader = connect_with_receive_buffer(&guest, 4096);
    let subs = ["h0", "h1", "h2", "h3"];
    for (n, sub) in subs.into_iter().enumerate() {
        send(&mut reader, &format!(r#"["REQ","{sub}",{{}}]"#));
        // Twice stop reading for 4 s, and otherwise read slowly.
        if n % 2 == 0 {
            thread::sleep(Duration::from_secs(4));
        }
        let mut received = Vec::new();
        loop {
            match receive(&mut reader) {
                Reply::Event(id, event) if id == sub => received.push(event),
                Reply::Eose(id) if id == sub => break,
                reply => panic!("expected history for {sub}, got {reply:?}"),
            }
            thread::sleep(Duration::from_millis(10));
        }
        let received: Vec<_> = received.iter().map(|e| e.field("id")).collect();
        assert_eq!(received, expected, "{sub}");
    }
    assert!(subscribe(&mut reader, "after", &[r#"{"ids":[]}"#]).is_empty());
}

#[test]
fn reader_that_falls_behind_live_events_is_closed() {
    let guest = Guest::boot();
    let mut publisher = connect(&guest);
    let mut subscriber = connect(&guest);
    let subs: Vec<_> = (0..8).map(|n| format!("live-{n}")).collect();
    for sub in &subs {
        let filter = r#"{"kinds":[20001],"limit":0}"#;
        assert!(subscribe(&mut subscriber, sub, &[filter]).is_empty());
    }
    let _idle: Vec<_> = (0..30).map(|_| connect(&guest)).collect();
    assert_eq!(try_connect(&guest).unwrap_err(), 503);

    // The subscriber stops reading. Each event queues eight copies of about 48 KB for it, so its
    // 2 MiB delivery queue overflows a few events after the transport buffers fill up. Publishing
    // goes on for four seconds, and the publisher's own replies keep arriving meanwhile.
    let events: Vec<_> = (0..40)
        .map(|n| {
            signed(
                20001,
                1_700_000_000 + n,
                &format!("{n} {}", "y".repeat(48_000)),
            )
        })
        .collect();
    for event in &events {
        publish(&mut publisher, event, Some(true));
        thread::sleep(Duration::from_millis(100));
    }

    // Once it reads again, it gets what the transport held and then a policy violation close,
    // rather than a silent gap in its subscriptions.
    let (replies, code) = receive_until_close(&mut subscriber);
    assert_eq!(code, 1008);
    assert!(replies.len() < events.len() * subs.len());
    for reply in replies {
        let Reply::Event(sub, event) = reply else {
            panic!("expected an event before the close frame");
        };
        assert!(subs.contains(&sub) && events.contains(&event), "{sub}");
    }
    // Its session is free again.
    assert!(subscribe(&mut connect(&guest), "after", &[r#"{"ids":[]}"#]).is_empty());
}
