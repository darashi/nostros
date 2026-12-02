use std::thread;
use std::time::Duration;

use crate::Guest;
use crate::fixture::signed;
use crate::wire::{
    Reply, connect, connect_with_receive_buffer, publish, receive, receive_until_close, request,
    send, subscribe,
};

#[test]
fn back_to_back_requests() {
    let guest = Guest::boot();
    // Closed connections in TIME-WAIT must leave room for new requests.
    for n in 0..200 {
        assert_eq!(
            request(guest.addr, "GET", "/", &[]).unwrap(),
            (200, b"Please use a Nostr client to connect.\n".to_vec()),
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
    // buffer for one socket. The requests go out together, so their replays share the relay's
    // queue for this connection.
    let mut reader = connect_with_receive_buffer(&guest, 4096);
    let subs = ["h0", "h1", "h2", "h3"];
    for sub in subs {
        send(&mut reader, &format!(r#"["REQ","{sub}",{{}}]"#));
    }
    let mut received = subs.map(|_| Vec::new());
    let mut open = subs.len();
    let mut count = 0;
    while open > 0 {
        // Twice stop reading for 4 s, and otherwise read slowly.
        if count == 0 || count == 2 * history.len() {
            thread::sleep(Duration::from_secs(4));
        }
        count += 1;
        let (sub, event) = match receive(&mut reader) {
            Reply::Event(sub, event) => (sub, Some(event)),
            Reply::Eose(sub) => (sub, None),
            reply => panic!("expected history, got {reply:?}"),
        };
        let n = subs.iter().position(|s| *s == sub).unwrap();
        match event {
            Some(event) => received[n].push(event.field("id").to_owned()),
            None => open -= 1,
        }
        thread::sleep(Duration::from_millis(10));
    }
    for (sub, received) in subs.iter().zip(&received) {
        assert_eq!(received, &expected, "{sub}");
    }
    assert!(subscribe(&mut reader, "after", &[r#"{"ids":[]}"#]).is_empty());
}

#[test]
fn reader_that_falls_behind_live_events_is_closed() {
    let guest = Guest::boot();
    let mut publisher = connect(&guest);
    let mut subscriber = connect(&guest);
    let subs: Vec<_> = (0..8).map(|n| format!("live-{n}")).collect();
    let filter = r#"{"kinds":[20001],"limit":0}"#;
    for sub in &subs {
        assert!(subscribe(&mut subscriber, sub, &[filter]).is_empty());
    }
    let mut reader = connect(&guest);
    assert!(subscribe(&mut reader, "live", &[filter]).is_empty());

    // The subscriber stops reading. Each event queues eight copies of about 48 KB for it, so its
    // 2 MiB delivery queue overflows a few events after the transport buffers fill up. Publishing
    // goes on for four seconds, and the other subscriber keeps receiving every event.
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
        assert_eq!(
            receive(&mut reader),
            Reply::Event("live".into(), event.clone())
        );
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
    assert!(subscribe(&mut connect(&guest), "after", &[r#"{"ids":[]}"#]).is_empty());
}
