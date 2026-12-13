//! nostros admission policy for messages decoded by nostrwire.
use alloc::{format, string::String};
use nostrwire::{ClientMessage, Event, Filter, RelayMessage, SubscriptionId, Tag, hex};

use crate::json::{self, Parser};

// strfry's maxEventSize, maxNumTags and maxTagValSize.
// The WebSocket message limit bounds REQ size and filter values.
const MAX_EVENT_BYTES: usize = 64 * 1024;
const MAX_FUTURE_SECONDS: i64 = 15 * 60;
const MAX_TAGS: usize = 2000;
const MAX_TAG_VALUE_BYTES: usize = 1024;

fn validate_tags(tags: &[Tag]) -> json::Result<()> {
    if tags.len() > MAX_TAGS {
        return Err("invalid: too many tags");
    }
    if tags.iter().any(|tag| {
        tag.name().chars().count() == 1
            && tag
                .values()
                .first()
                .is_some_and(|v| v.len() > MAX_TAG_VALUE_BYTES)
    }) {
        return Err("invalid: tag value too long");
    }
    Ok(())
}

fn validate_event(event: &Event, message_bytes: usize, unix_s: i64) -> Result<(), String> {
    if message_bytes > MAX_EVENT_BYTES {
        return Err("invalid: event exceeds 64 KiB".into());
    }
    validate_tags(&event.tags)?;
    if event.kind == 0 {
        let mut metadata = Parser::new(&event.content);
        if metadata.peek() != Some(b'{') || metadata.raw().and_then(|_| metadata.end()).is_err() {
            return Err("invalid: metadata must be a JSON object".into());
        }
    }
    if event.created_at > unix_s.saturating_add(MAX_FUTURE_SECONDS) {
        return Err("invalid: created_at exceeds the relay clock by more than 15 minutes".into());
    }
    event.verify().map_err(|error| format!("invalid: {error}"))
}

fn supported_filter(filter: &Filter) -> bool {
    filter.extra.is_empty()
        && filter.search.is_none()
        && filter.tags.iter().all(|(key, values)| {
            !matches!(key.as_str(), "e" | "p")
                || values.iter().all(|v| hex::decode::<32>(v).is_some())
        })
}

// Decoding a timestamp maps both 0 and -0 to zero. Check its spelling only
// when a decoded timestamp is zero.
fn check_zero_timestamps(text: &str) -> json::Result<()> {
    let mut index = 0;
    Parser::new(text).array(|p| {
        index += 1;
        if index <= 2 {
            return p.skip_string();
        }
        p.object(|key, p| {
            let value = p.raw()?;
            if matches!(key.as_ref(), "since" | "until") && value == "-0" {
                Err("invalid timestamp")
            } else {
                Ok(())
            }
        })
    })
}

pub fn validate(message: &ClientMessage, text: &str, unix_s: i64) -> Result<(), RelayMessage> {
    match message {
        ClientMessage::Event(event) => validate_event(event, text.len(), unix_s)
            .map_err(|reason| RelayMessage::ok(event.id, false, reason)),
        ClientMessage::Req {
            subscription,
            filters,
        } => {
            if filters.is_empty() {
                return Err(RelayMessage::closed(
                    subscription.clone(),
                    "invalid: expected at least one filter",
                ));
            }
            let has_zero_timestamp = filters
                .iter()
                .any(|filter| filter.since == Some(0) || filter.until == Some(0));
            if !filters.iter().all(supported_filter)
                || (has_zero_timestamp && check_zero_timestamps(text).is_err())
            {
                return Err(RelayMessage::closed(
                    subscription.clone(),
                    "invalid: unsupported or malformed filter",
                ));
            }
            Ok(())
        }
        ClientMessage::Close(_) => Ok(()),
        _ => Err(RelayMessage::notice("unsupported: unknown client command")),
    }
}

// The JSON decoder may return NOTICE before it identifies a malformed event
// or filter. Recover an unambiguous ID so a refused REQ also ends its old subscription.
pub fn invalid_reply(reply: RelayMessage, text: &str) -> RelayMessage {
    let mut parser = Parser::new(text);
    let Ok(command) = parser.expect("[").and_then(|()| parser.string()) else {
        return reply;
    };
    match command.as_ref() {
        "REQ" | "EVENT" if matches!(reply, RelayMessage::Notice(_)) => {}
        "REQ" | "EVENT" | "CLOSE" => return reply,
        _ => return RelayMessage::notice("unsupported: unknown client command"),
    }

    if parser.expect(",").is_err() {
        return reply;
    }
    let mut argument = None;
    if parser
        .sequence("]", |p| {
            argument.get_or_insert(p.raw()?);
            Ok(())
        })
        .and_then(|_| parser.end())
        .is_err()
    {
        return reply;
    }
    let Some(raw) = argument else { return reply };
    if command == "REQ" {
        let id = Parser::new(raw)
            .string()
            .ok()
            .and_then(|s| SubscriptionId::new(s).ok());
        return id.map_or(reply, |sub| {
            RelayMessage::closed(sub, "invalid: unsupported or malformed filter")
        });
    }
    let mut id = None;
    if Parser::new(raw)
        .object(|key, p| {
            if key == "id" {
                let value = hex::decode::<32>(&p.string()?).ok_or("invalid id")?;
                if id.replace(value).is_some() {
                    return Err("duplicate id");
                }
            } else {
                p.raw()?;
            }
            Ok(())
        })
        .is_ok()
        && let Some(id) = id
    {
        return RelayMessage::ok(id, false, "invalid: expected a NIP-01 event object");
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Result<ClientMessage, RelayMessage> {
        let message = ClientMessage::parse_with_limits(input, &crate::connection::limits())
            .map_err(|e| invalid_reply(e.reply, input))?;
        validate(&message, input, i64::MAX)?;
        Ok(message)
    }

    #[test]
    fn only_accept_signed_event_objects_and_strip_unsigned_extensions() {
        // Independently signed using libsecp256k1.
        let id = "611a841c54ba1424eb7038906bccce93022098d0dcc277d450affa483eb11c0b";
        let author = "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f";
        let sig = "cfe95c3f1b2c83f9a0eb17543a241a4d46fa5200f9df669b793d572f56057c96e9c0db20326694f1801dd756a20561723ee20a1bf0a30a140389353f3208fcfd";
        let input = format!(
            r#"["EVENT",{{"id":"{id}","pubkey":"{author}","created_at":-1,"kind":0,"tags":[],"content":"{{}}","sig":"{sig}","unsigned":"outside the signed payload"}}]"#
        );
        let Ok(ClientMessage::Event(mut checked)) = parse(&input) else {
            panic!("Expected a valid signed kind 0 event");
        };
        assert_eq!(hex::encode(&checked.id), id);
        let output = checked.to_json();
        assert!(!output.contains("unsigned"));
        for malformed in [r#"{"extra":[01]}"#, r#"{"name":"\q"}"#, "{} 0", "[]"] {
            checked.content = malformed.into();
            assert_eq!(
                validate_event(&checked, input.len(), i64::MAX)
                    .unwrap_err()
                    .as_str(),
                "invalid: metadata must be a JSON object"
            );
        }

        let positional = format!(r#"["EVENT",["{id}","{author}",-1,0,[],"{{}}","{sig}"]]"#);
        assert!(matches!(parse(&positional), Err(RelayMessage::Notice(_))));

        let ambiguous = input.replace("\"kind\":0", "\"kind\":1,\"kind\":0");
        assert!(
            matches!(parse(&ambiguous), Err(RelayMessage::Ok { id: value, accepted: false, .. }) if hex::encode(&value) == id)
        );
    }

    #[test]
    fn filters_reject_duplicate_unknown_and_oversized_conditions() {
        for filter in [
            r#"{"since":1,"since":2}"#,
            r#"{"since":1,"s\u0069nce":2}"#,
            r##"{"#t":[],"#t":[]}"##,
            r#"{"kinds":null}"#,
            r#"{"since":-0}"#,
            r#"{"un\u0074il":-0}"#,
            r#"{"until":1e0}"#,
            r#"{"since":9223372036854775808}"#,
            r#"{"kinds":[65536]}"#,
            r#"{"unknown":[]}"#,
            r#"{"search":"nostros"}"#,
            r#"{"search":""}"#,
            r##"{"#topic":["nostros"]}"##,
            r##"{"#p":["invalid"]}"##,
            r#"{"kinds":[{}]}"#,
        ] {
            let message = format!(r#"["REQ","test",{filter}]"#);
            assert!(
                matches!(parse(&message), Err(RelayMessage::Closed {subscription, ..}) if subscription == "test")
            );
        }
        assert!(parse(r##"["REQ","s",{"since":0,"until":0,"#t":["-0"]}]"##).is_ok());
        let max_filters = crate::connection::limits().max_filters;
        let filters = |n| vec!["{}"; n].join(",");
        let message = format!(r#"["REQ","s",{}]"#, filters(max_filters));
        assert!(
            matches!(parse(&message), Ok(ClientMessage::Req {filters, ..}) if filters.len() == max_filters)
        );
        let message = format!(r#"["REQ","s",{}]"#, filters(max_filters + 1));
        assert!(
            matches!(parse(&message), Err(RelayMessage::Closed {subscription, ..}) if subscription == "s")
        );
    }

    #[test]
    fn tag_limits_follow_strfry() {
        let tags = |n| vec![nostrwire::Tag::named("v"); n];
        assert!(validate_tags(&tags(MAX_TAGS)).is_ok());
        assert!(validate_tags(&tags(MAX_TAGS + 1)).is_err());
        let tag = |name, n| [nostrwire::Tag::new(name, ["v".repeat(n)])];
        assert!(validate_tags(&tag("t", MAX_TAG_VALUE_BYTES)).is_ok());
        assert!(validate_tags(&tag("t", MAX_TAG_VALUE_BYTES + 1)).is_err());
        assert!(validate_tags(&tag("alt", MAX_TAG_VALUE_BYTES + 1)).is_ok());
    }

    #[test]
    fn reports_the_verification_error_with_the_event_id() {
        let signed = include_str!("../tests/guest/data/rust-nostr.jsonl")
            .lines()
            .next()
            .unwrap();
        let ClientMessage::Event(event) = ClientMessage::parse(signed).unwrap() else {
            panic!("expected event")
        };
        let mut tampered = event.clone();
        tampered.content.push('x');
        let mut bad_signature = event.clone();
        bad_signature.sig = [0; 64];
        for (invalid, expected) in [
            (tampered, nostrwire::VerifyError::IdMismatch),
            (bad_signature, nostrwire::VerifyError::BadSignature),
        ] {
            let text = ClientMessage::Event(invalid).to_json();
            assert_eq!(
                parse(&text).unwrap_err(),
                RelayMessage::ok(event.id, false, format!("invalid: {expected}"))
            );
        }
    }

    #[test]
    fn long_subscription_ids_are_rejected() {
        let id = "雪".repeat(64);
        let close = format!(r#"["CLOSE","{id}"]"#);
        assert!(matches!(parse(&close), Ok(ClientMessage::Close(actual)) if actual == id));
        let long = format!(r#"["REQ","{id}雪",{{}}]"#);
        assert!(matches!(parse(&long), Err(RelayMessage::Notice(_))));
    }

    #[test]
    #[ignore = "host performance benchmark"]
    fn relay_paths_benchmark() {
        use crate::connection::client_frame;
        use nostrwire::relay::Connection;
        use std::hint::black_box;
        use std::time::{Duration, Instant};

        fn measure<T>(name: &str, mut operation: impl FnMut() -> T) {
            let mut sample = |iterations| {
                let start = Instant::now();
                for _ in 0..iterations {
                    black_box(operation());
                }
                start.elapsed()
            };
            let mut iterations = 1;
            while sample(iterations) < Duration::from_millis(25) {
                iterations *= 2;
            }
            let mut samples = [Duration::ZERO; 5];
            for elapsed in &mut samples {
                *elapsed = sample(iterations);
            }
            samples.sort_unstable();
            let ns = samples[2].as_secs_f64() * 1e9 / f64::from(iterations);
            println!("{name:32} {ns:>10.1} ns/op");
        }

        let signed = include_str!("../tests/guest/data/rust-nostr.jsonl")
            .lines()
            .next()
            .unwrap();
        let Ok(ClientMessage::Event(mut event)) = parse(signed) else {
            panic!("expected a signed event");
        };
        measure("event/verify", || black_box(&event).verify().unwrap());
        for (name, content) in [
            ("plain", "Long multilingual note. 日本語 🚀 ".repeat(200)),
            ("escaped", "{\"x\":\"a\\b\"}\n".repeat(200)),
        ] {
            event.content = content;
            let encode = || black_box(&event).to_json();
            let json = encode();
            measure(&format!("event/encode/{name}"), encode);
            measure(&format!("event/parse/{name}"), || {
                Event::from_json(black_box(&json)).unwrap()
            });
        }
        measure("req/parse", || {
            parse(black_box(r#"["REQ","notes",{"kinds":[1,7],"limit":25}]"#))
                .ok()
                .unwrap()
        });
        for (size, chunk_size) in [(31, 64), (65_535, 65_550), (65_535, 1024)] {
            let mut text = String::from(r#"["CLOSE","bench"]"#);
            text.extend(core::iter::repeat_n(' ', size - text.len()));
            let wire = client_frame(0x81, text.as_bytes());
            let (mut frames, _) = Connection::upgraded();
            measure(&format!("ws/{size}/chunk-{chunk_size}"), || {
                let mut message = None;
                for mut chunk in black_box(&wire).chunks(chunk_size) {
                    message = frames.receive(&mut chunk);
                }
                message.unwrap()
            });
        }
    }
}
