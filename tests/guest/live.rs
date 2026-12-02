use std::collections::HashSet;

use crate::fixture::{event, quoted};
use crate::wire::{
    Reply, assert_reason, close, connect, connect_to, fragment, publish, receive, request, send,
    subscribe,
};
use crate::{AUTOCONFIGURED, Guest};

#[test]
fn live_subscriptions() {
    let guest = Guest::boot();
    let first = event("live");
    let later = event("after replacement");
    let ephemeral = event("ephemeral");
    let key = first.field("pubkey");
    let author = format!(r#"{{"authors":[{key}],"limit":0}}"#);
    let sub = "雪".repeat(64);
    let mut writer = connect(&guest);
    let mut one = connect(&guest);
    let mut two = connect(&guest);

    assert!(subscribe(&mut one, &sub, &[&author, &author]).is_empty());
    assert!(subscribe(&mut two, &sub, &[&author]).is_empty());
    publish(&mut writer, &first, Some(true));
    for reader in [&mut one, &mut two] {
        assert_eq!(receive(reader), Reply::Event(sub.clone(), first.clone()));
    }
    publish(&mut writer, &first, Some(true));

    // Replacing or closing the same subscription ID on one socket leaves the other independent.
    let ephemeral_only = format!(r#"{{"authors":[{key}],"kinds":[20001],"limit":0}}"#);
    assert!(subscribe(&mut one, &sub, &[&ephemeral_only]).is_empty());
    send(&mut two, &format!(r#"["CLOSE",{}]"#, quoted(&sub)));
    let no_ids = [r#"{"ids":[]}"#];
    assert!(subscribe(&mut two, "barrier", &no_ids).is_empty());

    publish(&mut writer, &later, Some(true));
    publish(&mut writer, &ephemeral, Some(true));
    assert_eq!(
        receive(&mut one),
        Reply::Event(sub.clone(), ephemeral.clone())
    );
    assert!(subscribe(&mut two, "barrier", &no_ids).is_empty());
    assert!(subscribe(&mut one, &sub, &[&ephemeral.id_filter()]).is_empty());
    assert_eq!(subscribe(&mut two, &sub, &[&later.id_filter()]), [later]);
}

#[test]
fn history_to_live_handoff() {
    let guest = Guest::boot();
    let notes: Vec<_> = (0..8).map(|n| event(&format!("handoff-{n}"))).collect();
    let mut writer = connect(&guest);
    let mut reader = connect(&guest);

    for note in &notes[..4] {
        publish(&mut writer, note, Some(true));
    }
    send(
        &mut reader,
        &format!(
            r#"["REQ","handoff",{{"authors":[{}]}}]"#,
            notes[0].field("pubkey")
        ),
    );
    for note in &notes[4..] {
        publish(&mut writer, note, Some(true));
    }

    let mut missing: HashSet<_> = notes.iter().map(|note| note.field("id")).collect();
    let mut ended_history = false;
    for _ in 0..=notes.len() {
        match receive(&mut reader) {
            Reply::Eose(sub) if sub == "handoff" => {
                assert!(!ended_history, "duplicate EOSE");
                assert!(
                    notes[..4]
                        .iter()
                        .all(|note| !missing.contains(note.field("id"))),
                    "stored events must precede EOSE"
                );
                ended_history = true;
            }
            Reply::Event(sub, note) if sub == "handoff" => {
                assert!(
                    missing.remove(note.field("id")),
                    "unexpected or duplicate event: {note:?}"
                );
            }
            reply => panic!("unexpected handoff message: {reply:?}"),
        }
    }
    assert!(ended_history && missing.is_empty());
}

#[test]
fn live_delivery_during_fragmented_request() {
    let guest = Guest::boot();
    let note = event("concurrent delivery");
    let mut writer = connect(&guest);
    let mut reader = connect(&guest);
    assert!(subscribe(&mut reader, "live", &[&note.id_filter()]).is_empty());

    fragment(&mut reader, r#"["REQ","partial","#, true, false);
    publish(&mut writer, &note, Some(true));
    assert_eq!(receive(&mut reader), Reply::Event("live".into(), note));
    fragment(&mut reader, r#"{"ids":[]}]"#, false, true);
    assert_eq!(receive(&mut reader), Reply::Eose("partial".into()));
}

#[test]
fn subscription_capacity() {
    let guest = Guest::boot();
    let mut ws = connect(&guest);
    let filters = [r#"{"limit":0}"#];
    for index in 0..16 {
        assert!(subscribe(&mut ws, &index.to_string(), &filters).is_empty());
    }
    send(&mut ws, r#"["REQ","extra",{"limit":0}]"#);
    let reply = receive(&mut ws);
    let Reply::Closed(sub, reason) = reply else {
        panic!("expected CLOSED, got {reply:?}")
    };
    assert_eq!(sub, "extra");
    assert_reason(&reason);

    send(&mut ws, r#"["CLOSE","0"]"#);
    assert!(subscribe(&mut ws, "extra", &filters).is_empty());
}

#[test]
fn live_fanout_to_512_subscribers() {
    let guest = Guest::boot_dual_stack(AUTOCONFIGURED, "");
    let item = event("fanout");
    let mut writer = connect(&guest);
    let filter = item.id_filter();
    let mut readers: Vec<_> = [guest.addr, guest.addr6.unwrap()]
        .into_iter()
        .cycle()
        .take(512)
        .map(|addr| {
            let mut reader = connect_to(addr);
            assert!(subscribe(&mut reader, "live", &[&filter]).is_empty());
            reader
        })
        .collect();

    // Replacing one of the earlier sessions must preserve the later subscriptions.
    close(&mut readers[0]);
    readers[0] = connect(&guest);
    assert!(subscribe(&mut readers[0], "live", &[&filter]).is_empty());
    assert_eq!(
        request(guest.addr, "GET", "/", &[]).unwrap(),
        (200, b"Please use a Nostr client to connect.\n".to_vec())
    );

    publish(&mut writer, &item, Some(true));
    for reader in &mut readers {
        assert_eq!(receive(reader), Reply::Event("live".into(), item.clone()));
    }
}
