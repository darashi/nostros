use std::collections::HashSet;

use nostr::Keys;
use serde_json::json;
use tungstenite::Error;

use crate::wire::{
    assert_reason, close, connect, fragment, publish, receive, request, send, subscribe,
    try_connect,
};
use crate::{Guest, event, now};

#[test]
fn live_subscriptions() {
    let guest = Guest::boot();
    let keys = Keys::generate();
    let time = now();
    let first = event(&keys, "live", 1, json!([]), time);
    let later = event(&keys, "after replacement", 1, json!([]), time);
    let ephemeral = event(&keys, "", 20_001, json!([]), time);
    let author = json!({"authors": [first["pubkey"]], "limit": 0});
    let sub = "雪".repeat(64);
    let mut writer = connect(&guest);
    let mut one = connect(&guest);
    let mut two = connect(&guest);

    assert!(subscribe(&mut one, &sub, &[author.clone(), author.clone()]).is_empty());
    assert!(subscribe(&mut two, &sub, std::slice::from_ref(&author)).is_empty());
    publish(&mut writer, &first, Some(true));
    for reader in [&mut one, &mut two] {
        assert_eq!(receive(reader), json!(["EVENT", sub, first]));
    }
    publish(&mut writer, &first, Some(true));

    // Replacing or closing the same subscription ID on one socket leaves the other independent.
    let ephemeral_only = json!({"authors": [first["pubkey"]], "kinds": [20_001], "limit": 0});
    assert!(subscribe(&mut one, &sub, &[ephemeral_only]).is_empty());
    send(&mut two, json!(["CLOSE", sub]));
    let no_ids = [json!({"ids": []})];
    assert!(subscribe(&mut two, "barrier", &no_ids).is_empty());

    publish(&mut writer, &later, Some(true));
    publish(&mut writer, &ephemeral, Some(true));
    assert_eq!(receive(&mut one), json!(["EVENT", sub, ephemeral]));
    assert!(subscribe(&mut two, "barrier", &no_ids).is_empty());
    assert!(subscribe(&mut one, &sub, &[json!({"ids": [ephemeral["id"]]})]).is_empty());
    assert_eq!(
        subscribe(&mut two, &sub, &[json!({"ids": [later["id"]]})]),
        [later]
    );
}

#[test]
fn history_to_live_handoff() {
    let guest = Guest::boot();
    let keys = Keys::generate();
    let time = now();
    let notes: Vec<_> = (0..8)
        .map(|n| event(&keys, &n.to_string(), 1, json!([]), time))
        .collect();
    let mut writer = connect(&guest);
    let mut reader = connect(&guest);

    for note in &notes[..4] {
        publish(&mut writer, note, Some(true));
    }
    send(
        &mut reader,
        json!(["REQ", "handoff", {"authors": [notes[0]["pubkey"]]}]),
    );
    for note in &notes[4..] {
        publish(&mut writer, note, Some(true));
    }

    let id = |note: &serde_json::Value| note["id"].as_str().unwrap().to_owned();
    let mut missing: HashSet<_> = notes.iter().map(id).collect();
    let mut ended_history = false;
    for _ in 0..=notes.len() {
        let reply = receive(&mut reader);
        if reply == json!(["EOSE", "handoff"]) {
            assert!(!ended_history, "duplicate EOSE");
            assert!(
                notes[..4].iter().all(|note| !missing.contains(&id(note))),
                "stored events must precede EOSE"
            );
            ended_history = true;
        } else {
            assert_eq!(reply[0], "EVENT");
            assert_eq!(reply[1], "handoff");
            assert!(
                missing.remove(&id(&reply[2])),
                "unexpected or duplicate event: {reply}"
            );
        }
    }
    assert!(ended_history && missing.is_empty());
}

#[test]
fn live_delivery_during_fragmented_request() {
    let guest = Guest::boot();
    let note = event(
        &Keys::generate(),
        "concurrent delivery",
        1,
        json!([]),
        now(),
    );
    let mut writer = connect(&guest);
    let mut reader = connect(&guest);
    assert!(subscribe(&mut reader, "live", &[json!({"ids": [note["id"]]})]).is_empty());

    fragment(&mut reader, r#"["REQ","partial","#, true, false);
    publish(&mut writer, &note, Some(true));
    assert_eq!(receive(&mut reader), json!(["EVENT", "live", note]));
    fragment(&mut reader, r#"{"ids":[]}]"#, false, true);
    assert_eq!(receive(&mut reader), json!(["EOSE", "partial"]));
}

#[test]
fn subscription_capacity() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let filters = [json!({"limit": 0})];
    for index in 0..16 {
        assert!(subscribe(&mut ws, &index.to_string(), &filters).is_empty());
    }
    send(&mut ws, json!(["REQ", "extra", filters[0]]));
    let refused = receive(&mut ws);
    assert_eq!(refused[0], "CLOSED");
    assert_eq!(refused[1], "extra");
    assert_reason(&refused[2]);

    send(&mut ws, json!(["CLOSE", "0"]));
    assert!(subscribe(&mut ws, "extra", &filters).is_empty());
}

#[test]
fn live_fanout_at_connection_capacity() {
    let guest = Guest::boot();
    let item = event(&Keys::generate(), "fanout", 20_001, json!([]), now());
    let mut writer = connect(&guest);
    let mut readers: Vec<_> = (0..31).map(|_| connect(&guest)).collect();
    let filters = [json!({"ids": [item["id"]]})];
    for reader in &mut readers {
        assert!(subscribe(reader, "live", &filters).is_empty());
    }
    match try_connect(&guest) {
        Err(Error::Http(response)) => assert_eq!(response.status().as_u16(), 503),
        other => panic!("expected HTTP 503 at capacity, got {other:?}"),
    }
    assert_eq!(
        request(guest.addr, "GET", "/", &[]).unwrap(),
        (200, b"Hello, world!\n".to_vec())
    );

    publish(&mut writer, &item, Some(true));
    for reader in &mut readers {
        assert_eq!(receive(reader), json!(["EVENT", "live", item]));
    }
    close(&mut readers.pop().unwrap());
    let mut replacement = connect(&guest);
    assert!(subscribe(&mut replacement, "live", &filters).is_empty());
}
