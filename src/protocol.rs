use alloc::{borrow::Cow, format, string::String, vec::Vec};
use core::{fmt::Write, mem::size_of};

use crate::crypto::{sha256, unhex, verify};
use crate::json::{self, Parser, quote};

const MAX_FILTERS: usize = 8;
const MAX_FILTER_VALUES: usize = 256;
const MAX_REQ_BYTES: usize = 16 * 1024;
const MAX_TAGS: usize = 256;
const MAX_TAG_ELEMENTS: usize = 1024;
const RATE_LIMITED: &str = "rate-limited: slow down before retrying";

pub enum Command {
    Event(Event),
    Req(String, Vec<Filter>),
    Close(String),
}

pub enum Rejection {
    Event(String, &'static str),
    Req(String, &'static str),
    Notice(&'static str),
}

#[derive(Debug)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

impl Event {
    fn read(raw: &str) -> json::Result<Self> {
        let mut id = None;
        let mut pubkey = None;
        let mut created_at = None;
        let mut kind = None;
        let mut tags = None;
        let mut content = None;
        let mut sig = None;
        Parser::new(raw).object(|key, p| match key.as_ref() {
            "id" => set_once(&mut id, p.owned_string()?),
            "pubkey" => set_once(&mut pubkey, p.owned_string()?),
            "created_at" => set_once(&mut created_at, p.integer()?),
            "kind" => set_once(&mut kind, p.integer()?),
            "tags" => set_once(&mut tags, read_tags(p)?),
            "content" => set_once(&mut content, p.owned_string()?),
            "sig" => set_once(&mut sig, p.owned_string()?),
            _ => p.raw().map(|_| ()),
        })?;
        Ok(Self {
            id: id.ok_or("missing id")?,
            pubkey: pubkey.ok_or("missing pubkey")?,
            created_at: created_at.ok_or("missing created_at")?,
            kind: kind.ok_or("missing kind")?,
            tags: tags.ok_or("missing tags")?,
            content: content.ok_or("missing content")?,
            sig: sig.ok_or("missing sig")?,
        })
    }

    fn verify(&self) -> json::Result<()> {
        let id = unhex::<32>(&self.id).ok_or("invalid: malformed event id")?;
        let author = unhex::<32>(&self.pubkey).ok_or("invalid: malformed pubkey")?;
        let signature = unhex::<64>(&self.sig).ok_or("invalid: malformed signature")?;
        if self.kind == 0 {
            let mut metadata = Parser::new(&self.content);
            if metadata.peek() != Some(b'{') || metadata.raw().and_then(|_| metadata.end()).is_err()
            {
                return Err("invalid: metadata must be a JSON object");
            }
        }
        let mut canonical = format!("[0,\"{}\",{},{},", self.pubkey, self.created_at, self.kind);
        write_tags(&mut canonical, &self.tags);
        canonical.push(',');
        quote(&mut canonical, &self.content);
        canonical.push(']');
        if sha256(canonical.as_bytes()) != id {
            return Err("invalid: event id does not match its contents");
        }
        verify(&author, &id, &signature)
    }

    pub(crate) fn write_json(&self, out: &mut String) {
        out.push_str("{\"id\":");
        quote(out, &self.id);
        out.push_str(",\"pubkey\":");
        quote(out, &self.pubkey);
        write!(
            out,
            ",\"created_at\":{},\"kind\":{},\"tags\":",
            self.created_at, self.kind
        )
        .unwrap();
        write_tags(out, &self.tags);
        out.push_str(",\"content\":");
        quote(out, &self.content);
        out.push_str(",\"sig\":");
        quote(out, &self.sig);
        out.push('}');
    }

    pub fn d_tag(&self) -> &str {
        self.tags
            .iter()
            .find(|tag| tag[0] == "d")
            .and_then(|tag| tag.get(1))
            .map_or("", String::as_str)
    }

    pub fn memory_bytes(&self) -> usize {
        size_of::<Self>()
            + self.id.capacity()
            + self.pubkey.capacity()
            + self.sig.capacity()
            + self.content.capacity()
            + self.tags.capacity() * size_of::<Vec<String>>()
            + self.tags.iter().map(strings_bytes).sum::<usize>()
    }
}

fn strings_bytes(values: &Vec<String>) -> usize {
    values.capacity() * size_of::<String>() + values.iter().map(String::capacity).sum::<usize>()
}

fn write_tags(out: &mut String, tags: &[Vec<String>]) {
    out.push('[');
    for (i, tag) in tags.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push('[');
        for (j, element) in tag.iter().enumerate() {
            if j != 0 {
                out.push(',');
            }
            quote(out, element);
        }
        out.push(']');
    }
    out.push(']');
}

fn read_tags(p: &mut Parser<'_>) -> json::Result<Vec<Vec<String>>> {
    let mut tags = Vec::new();
    let mut remaining = MAX_TAG_ELEMENTS;
    p.array(|p| {
        if tags.len() == MAX_TAGS {
            return Err("too many tags");
        }
        let mut tag = Vec::new();
        p.array(|p| {
            if remaining == 0 {
                return Err("too many tag elements");
            }
            remaining -= 1;
            tag.push(p.owned_string()?);
            Ok(())
        })?;
        if tag.is_empty() {
            return Err("empty tag");
        }
        tags.push(tag);
        Ok(())
    })?;
    Ok(tags)
}

#[derive(Debug, Default)]
pub struct Filter {
    pub ids: Option<Vec<String>>,
    pub authors: Option<Vec<String>>,
    pub kinds: Option<Vec<u16>>,
    pub tags: Vec<(u8, Vec<String>)>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<usize>,
}

impl Filter {
    pub fn matches(&self, event: &Event) -> bool {
        self.since.is_none_or(|t| t <= event.created_at)
            && self.until.is_none_or(|t| t >= event.created_at)
            && self
                .ids
                .as_ref()
                .is_none_or(|ids| ids.binary_search(&event.id).is_ok())
            && self
                .authors
                .as_ref()
                .is_none_or(|authors| authors.binary_search(&event.pubkey).is_ok())
            && self
                .kinds
                .as_ref()
                .is_none_or(|kinds| kinds.binary_search(&event.kind).is_ok())
            && self.tags.iter().all(|(key, values)| {
                event.tags.iter().any(|tag| {
                    tag[0].as_bytes() == [*key]
                        && tag.get(1).is_some_and(|v| values.binary_search(v).is_ok())
                })
            })
    }

    pub fn memory_bytes(&self) -> usize {
        size_of::<Self>()
            + self.ids.as_ref().map_or(0, strings_bytes)
            + self.authors.as_ref().map_or(0, strings_bytes)
            + self
                .kinds
                .as_ref()
                .map_or(0, |v| v.capacity() * size_of::<u16>())
            + self.tags.capacity() * size_of::<(u8, Vec<String>)>()
            + self
                .tags
                .iter()
                .map(|(_, values)| strings_bytes(values))
                .sum::<usize>()
    }
}

fn set_once<T>(field: &mut Option<T>, value: T) -> json::Result<()> {
    if field.replace(value).is_some() {
        return Err("duplicate field");
    }
    Ok(())
}

fn read_values<'a, T: Ord>(
    p: &mut Parser<'a>,
    remaining: &mut usize,
    mut element: impl FnMut(&mut Parser<'a>) -> json::Result<T>,
) -> json::Result<Vec<T>> {
    let mut values = Vec::new();
    p.array(|p| {
        *remaining = remaining.checked_sub(1).ok_or("too many filter values")?;
        values.push(element(p)?);
        Ok(())
    })?;
    values.sort_unstable();
    values.dedup();
    Ok(values)
}

impl Filter {
    fn read(raw: &str) -> json::Result<Self> {
        let mut filter = Self::default();
        let mut remaining = MAX_FILTER_VALUES;
        Parser::new(raw).object(|key, p| match key.as_ref() {
            "since" => set_once(&mut filter.since, p.integer()?),
            "until" => set_once(&mut filter.until, p.integer()?),
            "limit" => set_once(&mut filter.limit, p.integer()?),
            "kinds" => set_once(
                &mut filter.kinds,
                read_values(p, &mut remaining, Parser::integer)?,
            ),
            "ids" | "authors" => {
                let values = read_values(p, &mut remaining, read_filter_hex)?;
                if key == "ids" {
                    set_once(&mut filter.ids, values)
                } else {
                    set_once(&mut filter.authors, values)
                }
            }
            _ => {
                let [b'#', letter] = *key.as_bytes() else {
                    return Err("unrecognized filter field");
                };
                if !letter.is_ascii_alphabetic() || filter.tags.iter().any(|(k, _)| *k == letter) {
                    return Err("invalid or duplicate tag filter");
                }
                let values = if matches!(letter, b'e' | b'p') {
                    read_values(p, &mut remaining, read_filter_hex)?
                } else {
                    read_values(p, &mut remaining, Parser::owned_string)?
                };
                filter.tags.push((letter, values));
                Ok(())
            }
        })?;
        filter.tags.sort_unstable_by_key(|(key, _)| *key);
        Ok(filter)
    }
}

fn read_filter_hex(p: &mut Parser<'_>) -> json::Result<String> {
    let text = p.string()?;
    if unhex::<32>(&text).is_none() {
        return Err("expected complete lowercase hex");
    }
    Ok(text.into_owned())
}

// Borrow arguments so malformed and throttled requests can still be correlated.
// One extra filter distinguishes an oversized request without storing its tail.
struct Envelope<'a> {
    command: Cow<'a, str>,
    argument: Option<&'a str>,
    rest: Vec<&'a str>,
}

impl<'a> Envelope<'a> {
    fn read(input: &'a str) -> json::Result<Self> {
        let mut p = Parser::new(input);
        let mut command = None;
        let mut argument = None;
        let mut rest = Vec::new();
        p.array(|p| {
            if command.is_none() {
                command = Some(p.string()?);
            } else {
                let raw = p.raw()?;
                if argument.is_none() {
                    argument = Some(raw);
                } else if rest.len() <= MAX_FILTERS {
                    rest.push(raw);
                }
            }
            Ok(())
        })?;
        p.end()?;
        Ok(Self {
            command: command.ok_or("empty command")?,
            argument,
            rest,
        })
    }
}

fn rejected_event(raw: Option<&str>, reason: &'static str) -> Rejection {
    let mut id = None;
    let valid = raw.is_some_and(|raw| {
        Parser::new(raw)
            .object(|key, p| {
                if key == "id" {
                    set_once(&mut id, p.string()?)
                } else {
                    p.raw().map(|_| ())
                }
            })
            .is_ok()
    });
    Rejection::Event(
        id.filter(|s| valid && s.len() <= 64)
            .unwrap_or_default()
            .into_owned(),
        reason,
    )
}

pub fn parse(input: &str, rate_limited: bool) -> Result<Command, Rejection> {
    let Envelope {
        command,
        argument,
        rest,
    } = Envelope::read(input)
        .map_err(|_| Rejection::Notice("invalid: expected a JSON command array"))?;
    match command.as_ref() {
        "EVENT" => {
            let invalid = "invalid: expected a NIP-01 event object";
            if rate_limited {
                return Err(rejected_event(argument, RATE_LIMITED));
            }
            let Some(raw) = argument.filter(|r| rest.is_empty() && r.starts_with('{')) else {
                return Err(rejected_event(argument, invalid));
            };
            let event: Event = Event::read(raw).map_err(|_| rejected_event(Some(raw), invalid))?;
            if let Err(reason) = event.verify() {
                let id = if event.id.len() <= 64 {
                    event.id
                } else {
                    String::new()
                };
                return Err(Rejection::Event(id, reason));
            }
            Ok(Command::Event(event))
        }
        "REQ" | "CLOSE" => {
            let id = argument
                .and_then(|r| Parser::new(r).string().ok())
                .filter(|s| !s.is_empty() && s.chars().count() <= 64)
                .map(Cow::into_owned);
            let Some(id) = id else {
                let reason = "invalid: subscription id must contain 1 to 64 characters";
                return Err(if command == "REQ" {
                    Rejection::Req(String::new(), reason)
                } else {
                    Rejection::Notice(reason)
                });
            };
            if command == "CLOSE" {
                return if rest.is_empty() {
                    Ok(Command::Close(id))
                } else {
                    Err(Rejection::Notice("invalid: unexpected CLOSE arguments"))
                };
            }
            if rate_limited {
                return Err(Rejection::Req(id, RATE_LIMITED));
            }
            if rest.is_empty() || rest.len() > MAX_FILTERS || input.len() > MAX_REQ_BYTES {
                return Err(Rejection::Req(
                    id,
                    "invalid: expected 1 to 8 filters within 16 KiB",
                ));
            }
            let filters = rest
                .into_iter()
                .map(Filter::read)
                .collect::<Result<_, _>>()
                .map_err(|_| {
                    Rejection::Req(id.clone(), "invalid: unsupported or malformed filter")
                })?;
            Ok(Command::Req(id, filters))
        }
        _ => Err(Rejection::Notice("unsupported: unknown client command")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accept_signed_event_objects_and_strip_unsigned_extensions() {
        // Independently signed using libsecp256k1.
        let id = "611a841c54ba1424eb7038906bccce93022098d0dcc277d450affa483eb11c0b";
        let author = "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f";
        let sig = "cfe95c3f1b2c83f9a0eb17543a241a4d46fa5200f9df669b793d572f56057c96e9c0db20326694f1801dd756a20561723ee20a1bf0a30a140389353f3208fcfd";
        let input = format!(
            r#"["EVENT",{{"id":"{id}","pubkey":"{author}","created_at":-1,"kind":0,"tags":[],"content":"{{}}","sig":"{sig}","unsigned":"outside the signed payload"}}]"#
        );
        let Ok(Command::Event(mut checked)) = parse(&input, false) else {
            panic!("Expected a valid signed kind 0 event");
        };
        assert_eq!(checked.id, id);
        let mut output = String::new();
        checked.write_json(&mut output);
        assert!(!output.contains("unsigned"));
        for malformed in [r#"{"extra":[01]}"#, r#"{"name":"\q"}"#, "{} 0", "[]"] {
            checked.content = malformed.into();
            assert_eq!(
                checked.verify(),
                Err("invalid: metadata must be a JSON object")
            );
        }

        let positional = format!(r#"["EVENT",["{id}","{author}",-1,0,[],"{{}}","{sig}"]]"#);
        assert!(matches!(
            parse(&positional, false),
            Err(Rejection::Event(_, _))
        ));

        let ambiguous = input.replace("\"kind\":0", "\"kind\":1,\"kind\":0");
        assert!(matches!(parse(&ambiguous, false), Err(Rejection::Event(value, _)) if value == id));
    }

    #[test]
    fn filters_reject_duplicate_unknown_and_oversized_conditions() {
        for filter in [
            r#"{"since":1,"since":2}"#,
            r#"{"since":1,"s\u0069nce":2}"#,
            r##"{"#t":[],"#t":[]}"##,
            r#"{"kinds":null}"#,
            r#"{"since":-0}"#,
            r#"{"until":1e0}"#,
            r#"{"since":9223372036854775808}"#,
            r#"{"kinds":[65536]}"#,
            r#"{"unknown":[]}"#,
        ] {
            let message = format!(r#"["REQ","test",{filter}]"#);
            assert!(matches!(parse(&message, false), Err(Rejection::Req(id,_)) if id == "test"));
        }
        let message = format!(
            r#"["REQ","s",{{"kinds":[{}1]}}]"#,
            "1,".repeat(MAX_FILTER_VALUES)
        );
        assert!(matches!(parse(&message, false), Err(Rejection::Req(_, _))));
    }

    #[test]
    fn tag_and_filter_limits_apply_before_retaining_elements() {
        let tag_list = |n| format!("[{}]", vec![r#"["v"]"#; n].join(","));
        let tag_items = |n| format!("[[{}]]", vec![r#""v""#; n].join(","));
        assert!(read_tags(&mut Parser::new(&tag_list(MAX_TAGS))).is_ok());
        assert!(read_tags(&mut Parser::new(&tag_list(MAX_TAGS + 1))).is_err());
        assert!(read_tags(&mut Parser::new(&tag_items(MAX_TAG_ELEMENTS))).is_ok());
        assert!(read_tags(&mut Parser::new(&tag_items(MAX_TAG_ELEMENTS + 1))).is_err());
        assert!(read_tags(&mut Parser::new("[[]]")).is_err());

        let kinds = vec!["1"; MAX_FILTER_VALUES].join(",");
        let filter = format!(r#"{{"kinds":[{kinds}]}}"#);
        assert_eq!(Filter::read(&filter).unwrap().kinds, Some(vec![1]));
        let filter = format!(r##"{{"kinds":[{kinds}],"#t":["v"]}}"##);
        assert!(Filter::read(&filter).is_err());
    }

    #[test]
    fn throttled_clients_can_close_and_receive_correlated_rejections() {
        assert!(matches!(parse(r#"["EVENT",{"id":"abc"}]"#, true),
                         Err(Rejection::Event(id, RATE_LIMITED)) if id == "abc"));
        assert!(
            matches!(parse(r#"["REQ","s",{}]"#, true), Err(Rejection::Req(id, RATE_LIMITED)) if id == "s")
        );
        let id = "雪".repeat(64);
        let close = format!(r#"["CLOSE","{id}"]"#);
        assert!(matches!(parse(&close, true), Ok(Command::Close(actual)) if actual == id));
        let long = format!(r#"["REQ","{id}雪",{{}}]"#);
        assert!(matches!(parse(&long, false), Err(Rejection::Req(_, _))));
    }

    #[test]
    #[ignore = "host performance benchmark"]
    fn relay_paths_benchmark() {
        use crate::websocket::{Frames, client_frame};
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
        let Ok(Command::Event(mut event)) = parse(signed, false) else {
            panic!("expected a signed event");
        };
        measure("event/verify", || black_box(&event).verify().unwrap());
        for (name, content) in [
            ("plain", "Long multilingual note. 日本語 🚀 ".repeat(200)),
            ("escaped", "{\"x\":\"a\\b\"}\n".repeat(200)),
        ] {
            event.content = content;
            let encode = || {
                let mut json = String::new();
                black_box(&event).write_json(&mut json);
                json
            };
            let json = encode();
            measure(&format!("event/encode/{name}"), encode);
            measure(&format!("event/parse/{name}"), || {
                Event::read(black_box(&json)).unwrap()
            });
        }
        measure("req/parse", || {
            parse(
                black_box(r#"["REQ","notes",{"kinds":[1,7],"limit":25}]"#),
                false,
            )
            .ok()
            .unwrap()
        });
        for (size, chunk_size) in [(31, 64), (65_535, 65_550), (65_535, 1024)] {
            let wire = client_frame(0x81, &vec![b'x'; size]);
            let mut frames = Frames::default();
            measure(&format!("ws/{size}/chunk-{chunk_size}"), || {
                let mut message = None;
                for mut chunk in black_box(&wire).chunks(chunk_size) {
                    message = frames.receive(&mut chunk).unwrap();
                }
                message.unwrap()
            });
        }
    }
}
