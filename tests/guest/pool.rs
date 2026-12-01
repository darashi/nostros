use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::Guest;
use crate::fixture::{all, event};
use crate::wire::{
    Reply, connect, publish, receive, request, send, subscribe, try_connect, try_ping, try_send,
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
fn stalled_reader_releases_its_session() {
    let guest = Guest::boot();
    let item = event("fanout");
    let mut writer = connect(&guest);
    for stored in all().filter(|stored| *stored != item) {
        publish(&mut writer, &stored, None);
    }
    let filter = format!(r#"{{"ids":[{}],"limit":0}}"#, item.field("id"));
    let mut reader = connect(&guest);
    assert!(subscribe(&mut reader, "live", &[&filter]).is_empty());

    let mut stalled = connect(&guest);
    let _idle: Vec<_> = (0..29).map(|_| connect(&guest)).collect();
    assert_eq!(try_connect(&guest).unwrap_err(), 503);

    // Request the stored history, then keep the relay answering pings, without reading anything.
    // Pings are not rate limited, so the replies outgrow whatever the host and QEMU buffer.
    let stop = Arc::new(AtomicBool::new(false));
    let requests = thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            for n in 0..16 {
                let request = format!(r#"["REQ","h{n}",{{}}]"#);
                if try_send(&mut stalled, &request).is_err() {
                    return;
                }
            }
            while !stop.load(Ordering::Relaxed) && try_ping(&mut stalled, &[b'p'; 125]).is_ok() {}
        }
    });

    let started = Instant::now();
    let mut replacement = loop {
        match try_connect(&guest) {
            Ok(ws) => break ws,
            Err(status) => assert_eq!(status, 503),
        }
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "the stalled session still holds its slot"
        );
        // The other sessions keep working meanwhile.
        send(&mut reader, r#"["REQ","probe",{"ids":[]}]"#);
        assert_eq!(receive(&mut reader), Reply::Eose("probe".into()));
        thread::sleep(Duration::from_millis(250));
    };
    stop.store(true, Ordering::Relaxed);
    requests.join().unwrap();

    publish(&mut writer, &item, Some(true));
    assert_eq!(receive(&mut reader), Reply::Event("live".into(), item));
    assert!(subscribe(&mut replacement, "after", &[r#"{"limit":0}"#]).is_empty());
}
