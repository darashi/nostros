use crate::Guest;
use crate::fixture::{Event, array, event, quoted, raw, signed};
use crate::wire::{Reply, assert_reason, connect, publish, receive, receive_text, send, subscribe};

#[test]
fn event_validation() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let signed = event("validation");
    for (field, value) in [
        ("sig", quoted(&"00".repeat(64))),
        ("pubkey", signed.field("pubkey").to_uppercase()),
        ("content", quoted("tampered")),
        ("tags", r#"[["t",0]]"#.into()),
        ("kind", "65536".into()),
        ("kind", "true".into()),
    ] {
        let mut invalid = signed.clone();
        invalid.set(field, value);
        publish(&mut ws, &invalid, Some(false));
    }
    // A duplicate field invalidates the event but leaves the ID unambiguous.
    let duplicate = signed.encode().replacen('{', r#"{"kind":1,"#, 1);
    send(&mut ws, &format!(r#"["EVENT",{duplicate}]"#));
    let Reply::Ok(id, false, reason) = receive(&mut ws) else {
        panic!("expected a negative OK");
    };
    assert_eq!(quoted(&id), signed.field("id"));
    assert_reason(&reason);

    let filter = signed.id_filter();
    assert!(subscribe(&mut ws, "history", &[&filter]).is_empty());
    send(&mut ws, r#"["CLOSE","history"]"#);
    publish(&mut ws, &signed, Some(true));
    // Compare bytes so the check does not depend on the JSON code shared with the relay.
    send(&mut ws, &format!(r#"["REQ","history",{filter}]"#));
    let expected = format!(r#"["EVENT","history",{}]"#, raw("validation"));
    assert_eq!(receive_text(&mut ws), expected);
    assert_eq!(receive_text(&mut ws), r#"["EOSE","history"]"#);
}

#[test]
fn future_event() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let future = event("future");
    publish(&mut ws, &future, Some(false));
    assert!(subscribe(&mut ws, "future", &[&future.id_filter()]).is_empty());
}

#[test]
fn history_filters() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let older = event("older");
    let mut tied = [event("first"), event("second")];
    tied.sort_by(|a, b| a.field("id").cmp(b.field("id")));
    let other = event("other-kind");
    for note in [&tied[1], &older, &tied[0], &other] {
        publish(&mut ws, note, Some(true));
    }

    let author = older.field("pubkey");
    let timestamp = tied[0].field("created_at");
    let tags = array(older.field("tags"));
    let reference = array(tags[3])[1];
    let recipient = array(tags[4])[1];
    let combined = format!(
        r##"{{"authors":[{author}],"kinds":[1],"#Z":["topic"],"#t":["absent","two"],"#p":[{recipient}],"#e":[{reference}],"since":{timestamp},"until":{timestamp}}}"##
    );
    assert_eq!(subscribe(&mut ws, "q", &[&combined]), tied);
    let later = other.field("created_at").parse::<u64>().unwrap() + 1;
    for (field, value) in [
        ("ids", "[]"),
        ("authors", "[]"),
        ("kinds", "[]"),
        ("#t", "[]"),
        ("#Z", r#"["hint"]"#),
        ("#z", r#"["topic"]"#),
        ("since", &later.to_string()),
    ] {
        let filter = if field == "authors" {
            r#"{"authors":[]}"#.to_owned()
        } else {
            format!(r#"{{"authors":[{author}],"{field}":{value}}}"#)
        };
        assert!(subscribe(&mut ws, "q", &[&filter]).is_empty(), "{field}");
    }

    let first_filter = format!(r#"{{"authors":[{author}],"kinds":[1],"limit":1}}"#);
    let second_filter = format!(r#"{{"authors":[{author}],"limit":2}}"#);
    assert_eq!(
        subscribe(&mut ws, "q", &[&first_filter, &second_filter]),
        [other, tied[0].clone()]
    );
    let live_only = format!(r#"{{"authors":[{author}],"limit":0}}"#);
    assert_eq!(
        subscribe(&mut ws, "q", &[&live_only, &older.id_filter()]),
        [older]
    );
    assert!(subscribe(&mut ws, "q", &[&live_only]).is_empty());
}

#[test]
fn concurrent_requests_each_get_their_whole_history() {
    let guest = Guest::boot();
    let base = 1_700_000_000;
    let history: Vec<_> = (0..200)
        .map(|n| signed(1, base + n, &format!("concurrent {n}")))
        .collect();
    let mut writer = connect(&guest);
    for event in &history {
        publish(&mut writer, event, Some(true));
    }
    let ids = |events: &[Event]| -> Vec<_> {
        events
            .iter()
            .rev()
            .map(|e| e.field("id").to_owned())
            .collect()
    };
    // Together the requests match 700 events, more than one queue holds.
    let requests = [
        ("all", "{}".to_owned(), ids(&history)),
        ("kind", r#"{"kinds":[1]}"#.to_owned(), ids(&history)),
        ("newest", r#"{"limit":150}"#.to_owned(), ids(&history[50..])),
        (
            "since",
            format!(r#"{{"since":{}}}"#, base + 50),
            ids(&history[50..]),
        ),
    ];
    let mut reader = connect(&guest);
    for (sub, filter, _) in &requests {
        send(&mut reader, &format!(r#"["REQ","{sub}",{filter}]"#));
    }
    let mut received = requests.each_ref().map(|_| Vec::new());
    let mut open = requests.len();
    while open > 0 {
        let (sub, event) = match receive(&mut reader) {
            Reply::Event(sub, event) => (sub, Some(event)),
            Reply::Eose(sub) => (sub, None),
            reply => panic!("expected history, got {reply:?}"),
        };
        let n = requests.iter().position(|r| r.0 == sub).unwrap();
        match event {
            Some(event) => received[n].push(event.field("id").to_owned()),
            None => open -= 1,
        }
    }
    for ((sub, _, expected), received) in requests.iter().zip(&received) {
        assert_eq!(received, expected, "{sub}");
    }
}

#[test]
fn replacement() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    for kind in [0, 3, 19999, 30000] {
        let revision = |name: &str| event(&format!("{kind}-{name}"));
        let old = revision("old");
        let mut tied = [revision("a"), revision("b")];
        tied.sort_by(|a, b| a.field("id").cmp(b.field("id")));
        for note in [&old, &tied[1], &tied[0]] {
            publish(&mut ws, note, Some(true));
        }
        publish(&mut ws, &old, None);
        let author = old.field("pubkey");
        let query = format!(r#"{{"kinds":[{kind}],"authors":[{author}]}}"#);
        assert_eq!(subscribe(&mut ws, "latest", &[&query]), tied[..1]);
        send(&mut ws, r#"["CLOSE","latest"]"#);
        if kind == 30000 {
            let separate = event("separate");
            publish(&mut ws, &separate, Some(true));
            assert_eq!(
                subscribe(&mut ws, "address", &[&query]),
                [tied[0].clone(), separate.clone()]
            );
            let query =
                format!(r##"{{"kinds":[{kind}],"authors":[{author}],"#d":["different"]}}"##);
            assert_eq!(subscribe(&mut ws, "address", &[&query]), [separate]);
        }
    }
}

#[test]
fn invalid_requests() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    for bad in ["not JSON", r#"["UNKNOWN"]"#] {
        send(&mut ws, bad);
        assert!(matches!(receive(&mut ws), Reply::Notice(_)));
    }
    for field in ["ids", "authors", "#e", "#p"] {
        for invalid in ["a".repeat(63), "A".repeat(64)] {
            send(
                &mut ws,
                &format!(r#"["REQ","bad",{{"{field}":["{invalid}"]}}]"#),
            );
            let reply = receive(&mut ws);
            let Reply::Closed(sub, reason) = reply else {
                panic!("expected CLOSED, got {reply:?}")
            };
            assert_eq!(sub, "bad");
            assert_reason(&reason);
        }
    }
    assert!(subscribe(&mut ws, "valid", &[r#"{"limit":0}"#]).is_empty());
}

#[test]
fn only_a_rejected_req_ends_the_previous_subscription() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    assert!(subscribe(&mut ws, "s", &[r#"{"limit":0,"since":-0}"#]).is_empty());

    send(&mut ws, r#"["C\u004fUNT","s",{"limit":1,"limit":2}]"#);
    assert!(matches!(receive(&mut ws), Reply::Notice(_)));
    let first = event("live");
    publish(&mut ws, &first, Some(true));
    assert_eq!(receive(&mut ws), Reply::Event("s".into(), first));

    // At nostrwire's 32-level limit, the duplicate key must still end "s".
    let extra = format!("{}1{}", "[".repeat(31), "]".repeat(31));
    let replacement = format!(r#"["R\u0045Q","s",{{"limit":1,"lim\u0069t":2,"x":{extra}}}]"#);
    send(&mut ws, &replacement);
    let reply = receive(&mut ws);
    let Reply::Closed(sub, reason) = reply else {
        panic!("expected CLOSED, got {reply:?}");
    };
    assert_eq!(sub, "s");
    assert_reason(&reason);
    publish(&mut ws, &event("after replacement"), Some(true));
    // A stale live delivery would arrive before this EOSE.
    assert!(subscribe(&mut ws, "barrier", &[r#"{"limit":0}"#]).is_empty());
}

#[test]
fn rust_nostr_client_round_trip() {
    // Replay client requests and compare replies with a transcript from rust-nostr 0.44.8.
    let lines: Vec<_> = include_str!("data/rust-nostr.jsonl").lines().collect();
    let [publish, ok, request, event, eose] = lines[..] else {
        panic!("invalid transcript")
    };
    let guest = Guest::boot();
    let mut writer = connect(&guest);
    send(&mut writer, publish);
    assert_eq!(receive_text(&mut writer), ok);
    let mut reader = connect(&guest);
    send(&mut reader, request);
    assert_eq!(receive_text(&mut reader), event);
    assert_eq!(receive_text(&mut reader), eose);
}
