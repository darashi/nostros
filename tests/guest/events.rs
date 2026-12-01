use nostr::{ClientMessage, EventBuilder, Filter, JsonUtil, Keys, RelayMessage, SubscriptionId};
use serde_json::json;
use tungstenite::Message;

use crate::wire::{Ws, assert_reason, connect, publish, receive, send, subscribe};
use crate::{Guest, event, now};

#[test]
fn event_validation() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let keys = Keys::generate();
    let signed = event(
        &keys,
        "雪🌍 /<>&\u{2028}\n\"\\\r\t\u{8}\u{c}",
        1,
        json!([["t", "é"], ["alt"]]),
        now(),
    );
    for (field, value) in [
        ("sig", json!("00".repeat(64))),
        ("pubkey", json!(keys.public_key().to_hex().to_uppercase())),
        ("content", json!("tampered")),
        ("tags", json!([["t", 0]])),
        ("kind", json!(65536)),
        ("kind", json!(true)),
    ] {
        let mut invalid = signed.clone();
        invalid[field] = value;
        publish(&mut ws, &invalid, Some(false));
    }

    let filters = [json!({"ids": [signed["id"]]})];
    assert!(subscribe(&mut ws, "history", &filters).is_empty());
    send(&mut ws, json!(["CLOSE", "history"]));
    publish(&mut ws, &signed, Some(true));
    assert_eq!(subscribe(&mut ws, "history", &filters), [signed]);
}

#[test]
fn future_event() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let future = event(
        &Keys::generate(),
        "future note",
        1,
        json!([]),
        now() + 86_400,
    );
    publish(&mut ws, &future, Some(false));
    assert!(subscribe(&mut ws, "future", &[json!({"ids": [future["id"]]})]).is_empty());
}

#[test]
fn history_filters() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let keys = Keys::generate();
    let author = keys.public_key().to_hex();
    let timestamp = now() - 60;
    let reference = "ab".repeat(32);
    let recipient = Keys::generate().public_key().to_hex();
    let tags = json!([
        ["Z", "topic", "hint"],
        ["t", "one"],
        ["t", "two"],
        ["e", reference],
        ["p", recipient],
    ]);
    let older = event(&keys, "older", 1, tags.clone(), timestamp);
    let mut tied = [
        event(&keys, "first", 1, tags.clone(), timestamp + 1),
        event(&keys, "second", 1, tags, timestamp + 1),
    ];
    tied.sort_by(|a, b| a["id"].as_str().unwrap().cmp(b["id"].as_str().unwrap()));
    let other = event(&keys, "another kind", 1234, json!([]), timestamp + 2);
    for note in [&tied[1], &older, &tied[0], &other] {
        publish(&mut ws, note, Some(true));
    }

    let combined = json!({
        "authors": [author], "kinds": [1], "#Z": ["topic"], "#t": ["absent", "two"],
        "#p": [recipient], "#e": [reference], "since": timestamp + 1, "until": timestamp + 1,
    });
    assert_eq!(subscribe(&mut ws, "q", &[combined]), tied);
    for (field, value) in [
        ("ids", json!([])),
        ("authors", json!([])),
        ("kinds", json!([])),
        ("#t", json!([])),
        ("#Z", json!(["hint"])),
        ("#z", json!(["topic"])),
        ("since", json!(timestamp + 3)),
    ] {
        let mut filter = json!({"authors": [author]});
        filter[field] = value;
        assert!(subscribe(&mut ws, "q", &[filter]).is_empty(), "{field}");
    }

    let overlapping = [
        json!({"authors": [author], "kinds": [1], "limit": 1}),
        json!({"authors": [author], "limit": 2}),
    ];
    assert_eq!(
        subscribe(&mut ws, "q", &overlapping),
        [other, tied[0].clone()]
    );
    let live_only = json!({"authors": [author], "limit": 0});
    assert_eq!(
        subscribe(
            &mut ws,
            "q",
            &[live_only.clone(), json!({"ids": [older["id"]]})]
        ),
        [older]
    );
    assert!(subscribe(&mut ws, "q", &[live_only]).is_empty());
}

#[test]
fn replacement() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let keys = Keys::generate();
    let timestamp = now() - 60;
    for kind in [0, 3, 19999, 30000] {
        let tags = if kind == 30000 {
            json!([["d", "article"]])
        } else {
            json!([])
        };
        let revision = |name: &str, ts| {
            let content = if kind == 0 {
                json!({"name": name}).to_string()
            } else {
                name.to_owned()
            };
            event(&keys, &content, kind, tags.clone(), ts)
        };
        let old = revision("old", timestamp);
        let mut tied = [revision("a", timestamp + 1), revision("b", timestamp + 1)];
        tied.sort_by(|a, b| a["id"].as_str().unwrap().cmp(b["id"].as_str().unwrap()));
        for note in [&old, &tied[1], &tied[0]] {
            publish(&mut ws, note, Some(true));
        }
        publish(&mut ws, &old, None);
        let mut query = json!({"kinds": [kind], "authors": [keys.public_key().to_hex()]});
        assert_eq!(
            subscribe(&mut ws, "latest", std::slice::from_ref(&query)),
            tied[..1]
        );
        send(&mut ws, json!(["CLOSE", "latest"]));
        if kind == 30000 {
            let separate = event(&keys, "other", kind, json!([["d", "different"]]), timestamp);
            publish(&mut ws, &separate, Some(true));
            assert_eq!(
                subscribe(&mut ws, "address", std::slice::from_ref(&query)),
                [tied[0].clone(), separate.clone()]
            );
            query["#d"] = json!(["different"]);
            assert_eq!(subscribe(&mut ws, "address", &[query]), [separate]);
        }
    }
}

#[test]
fn invalid_requests() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    ws.send(Message::text("not JSON")).unwrap();
    assert_eq!(receive(&mut ws)[0], "NOTICE");
    send(&mut ws, json!(["UNKNOWN"]));
    assert_eq!(receive(&mut ws)[0], "NOTICE");
    for field in ["ids", "authors", "#e", "#p"] {
        for invalid in ["a".repeat(63), "A".repeat(64)] {
            send(&mut ws, json!(["REQ", "bad", {field: [invalid]}]));
            let reply = receive(&mut ws);
            assert_eq!(reply[0], "CLOSED");
            assert_eq!(reply[1], "bad");
            assert_reason(&reply[2]);
        }
    }
    assert!(subscribe(&mut ws, "valid", &[json!({"limit": 0})]).is_empty());
}

#[test]
fn rust_nostr_client_round_trip() {
    fn read_message(ws: &mut Ws) -> RelayMessage<'static> {
        let Message::Text(text) = ws.read().unwrap() else {
            panic!("Expected a Nostr text frame");
        };
        RelayMessage::from_json(text.as_bytes()).unwrap()
    }
    let guest = Guest::boot();
    let keys = Keys::generate();
    let signed = EventBuilder::text_note("rust-nostr interop")
        .sign_with_keys(&keys)
        .unwrap();
    let mut writer = connect(&guest);
    writer
        .send(Message::text(
            ClientMessage::event(signed.clone()).as_json(),
        ))
        .unwrap();
    let response = read_message(&mut writer);
    assert!(
        matches!(response, RelayMessage::Ok { event_id, status: true, .. } if event_id == signed.id)
    );

    let mut reader = connect(&guest);
    let sub = SubscriptionId::new("lookup");
    let request = ClientMessage::req(sub.clone(), vec![Filter::new().id(signed.id)]);
    reader.send(Message::text(request.as_json())).unwrap();
    let response = read_message(&mut reader);
    let RelayMessage::Event {
        subscription_id,
        event,
    } = response
    else {
        panic!("Expected the published event, got {response:?}");
    };
    assert_eq!(*subscription_id, sub);
    event.verify().unwrap();
    assert_eq!(*event, signed);
    assert_eq!(read_message(&mut reader), RelayMessage::eose(sub));
}
