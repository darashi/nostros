use alloc::{string::String, vec::Vec};
use core::{fmt, marker::PhantomData, mem::size_of};

use k256::schnorr::{Signature, VerifyingKey};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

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

#[derive(Debug, Deserialize, Serialize)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub kind: u16,
    #[serde(deserialize_with = "deserialize_tags")]
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

impl Event {
    fn verify(&self) -> Result<(), &'static str> {
        let id = decode_hex::<32>(&self.id).ok_or("invalid: malformed event id")?;
        let author = decode_hex::<32>(&self.pubkey).ok_or("invalid: malformed pubkey")?;
        let signature = decode_hex::<64>(&self.sig).ok_or("invalid: malformed signature")?;
        if self.kind == 0
            && (!self.content.trim_start().starts_with('{')
                || serde_json::from_str::<IgnoredAny>(&self.content).is_err())
        {
            return Err("invalid: metadata must be a JSON object");
        }
        let fields = (
            0u8,
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        );
        let canonical = serde_json::to_vec(&fields).expect("event fields serialize to JSON");
        if Sha256::digest(canonical)[..] != id {
            return Err("invalid: event id does not match its contents");
        }
        let key = VerifyingKey::from_bytes(&author).map_err(|_| "invalid: invalid public key")?;
        let sig =
            Signature::try_from(signature.as_slice()).map_err(|_| "invalid: invalid signature")?;
        // BIP-340 signs the 32-byte event id directly.
        key.verify_raw(&id, &sig)
            .map_err(|_| "invalid: signature verification failed")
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

fn lower_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if !lower_hex(s, N) {
        return None;
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes).ok()?;
    Some(bytes)
}

// Use SeqAccess rather than allocating an entire untrusted array before checking its length.
struct BoundedList<T, const N: usize>(Vec<T>);

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for BoundedList<T, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ListVisitor<T, const N: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for ListVisitor<T, N> {
            type Value = BoundedList<T, N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "an array of at most {N} elements")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    if items.len() == N {
                        return Err(A::Error::custom("array exceeds the relay limit"));
                    }
                    items.push(item);
                }
                Ok(BoundedList(items))
            }
        }
        d.deserialize_seq(ListVisitor::<T, N>(PhantomData))
    }
}

fn deserialize_tags<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<String>>, D::Error> {
    struct Tags;
    impl<'de> Visitor<'de> for Tags {
        type Value = Vec<Vec<String>>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an array of non-empty string arrays")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut tags = Vec::new();
            let mut elements = 0;
            while let Some(BoundedList(tag)) =
                seq.next_element::<BoundedList<String, MAX_TAG_ELEMENTS>>()?
            {
                elements += tag.len();
                if tag.is_empty() || tags.len() == MAX_TAGS || elements > MAX_TAG_ELEMENTS {
                    return Err(A::Error::custom("empty tag or too many tag elements"));
                }
                tags.push(tag);
            }
            Ok(tags)
        }
    }
    d.deserialize_seq(Tags)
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

fn set_once<T, E: de::Error>(field: &mut Option<T>, value: T) -> Result<(), E> {
    if field.replace(value).is_some() {
        return Err(E::custom("duplicate filter field"));
    }
    Ok(())
}

fn read_values<'de, T: Deserialize<'de> + Ord, M: MapAccess<'de>>(
    map: &mut M,
    remaining: &mut usize,
) -> Result<Vec<T>, M::Error> {
    let BoundedList(mut values) = map.next_value::<BoundedList<T, MAX_FILTER_VALUES>>()?;
    *remaining = remaining
        .checked_sub(values.len())
        .ok_or_else(|| M::Error::custom("too many filter values"))?;
    values.sort_unstable();
    values.dedup();
    Ok(values)
}

impl<'de> Deserialize<'de> for Filter {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Filter;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a NIP-01 filter object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Filter, M::Error> {
                let mut filter = Filter::default();
                let mut remaining = MAX_FILTER_VALUES;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "since" => set_once(&mut filter.since, map.next_value()?)?,
                        "until" => set_once(&mut filter.until, map.next_value()?)?,
                        "limit" => set_once(&mut filter.limit, map.next_value()?)?,
                        "kinds" => {
                            set_once(&mut filter.kinds, read_values(&mut map, &mut remaining)?)?
                        }
                        "ids" | "authors" | "#e" | "#p" => {
                            let values: Vec<String> = read_values(&mut map, &mut remaining)?;
                            if !values.iter().all(|s| lower_hex(s, 32)) {
                                return Err(M::Error::custom(
                                    "expected complete lowercase hex values",
                                ));
                            }
                            match key.as_str() {
                                "ids" => set_once(&mut filter.ids, values)?,
                                "authors" => set_once(&mut filter.authors, values)?,
                                _ => filter.tags.push((key.as_bytes()[1], values)),
                            }
                        }
                        _ => match key.as_bytes() {
                            [b'#', letter] if letter.is_ascii_alphabetic() => {
                                filter
                                    .tags
                                    .push((*letter, read_values(&mut map, &mut remaining)?));
                            }
                            _ => return Err(M::Error::custom("unrecognized filter field")),
                        },
                    }
                    if filter.tags.len() > 52 {
                        return Err(M::Error::custom("too many tag conditions"));
                    }
                }
                filter.tags.sort_unstable_by_key(|(key, _)| *key);
                if filter.tags.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                    return Err(M::Error::custom("duplicate tag filter"));
                }
                Ok(filter)
            }
        }
        d.deserialize_map(Fields)
    }
}

// Borrow raw arguments so routing errors can still identify the publication or subscription.
// Retain at most one extra argument to distinguish an oversized request from a full one.
struct Envelope<'a> {
    command: String,
    argument: Option<&'a RawValue>,
    rest: Vec<&'a RawValue>,
}

impl<'de> Deserialize<'de> for Envelope<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Message;
        impl<'de> Visitor<'de> for Message {
            type Value = Envelope<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Nostr client message")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let command = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("empty command"))?;
                let argument = seq.next_element()?;
                let mut rest = Vec::new();
                while let Some(value) = seq.next_element()? {
                    if rest.len() <= MAX_FILTERS {
                        rest.push(value);
                    }
                }
                Ok(Envelope {
                    command,
                    argument,
                    rest,
                })
            }
        }
        d.deserialize_seq(Message)
    }
}

fn rejected_event(raw: Option<&RawValue>, reason: &'static str) -> Rejection {
    #[derive(Deserialize)]
    struct Identity {
        id: String,
    }
    let id = raw
        .filter(|r| r.get().starts_with('{'))
        .and_then(|r| serde_json::from_str::<Identity>(r.get()).ok())
        .map(|v| v.id)
        .filter(|s| s.len() <= 64)
        .unwrap_or_default();
    Rejection::Event(id, reason)
}

pub fn parse(input: &str, rate_limited: bool) -> Result<Command, Rejection> {
    let Envelope {
        command,
        argument,
        rest,
    } = serde_json::from_str(input)
        .map_err(|_| Rejection::Notice("invalid: expected a JSON command array"))?;
    match command.as_str() {
        "EVENT" => {
            let invalid = "invalid: expected a NIP-01 event object";
            if rate_limited {
                return Err(rejected_event(argument, RATE_LIMITED));
            }
            let Some(raw) = argument.filter(|r| rest.is_empty() && r.get().starts_with('{')) else {
                return Err(rejected_event(argument, invalid));
            };
            let event: Event =
                serde_json::from_str(raw.get()).map_err(|_| rejected_event(Some(raw), invalid))?;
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
                .and_then(|r| serde_json::from_str::<String>(r.get()).ok())
                .filter(|s| !s.is_empty() && s.chars().count() <= 64);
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
                .map(|r| serde_json::from_str(r.get()))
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
    use k256::schnorr::SigningKey;
    use serde_json::json;

    fn hex(bytes: &[u8]) -> String {
        let mut output = vec![0; bytes.len() * 2];
        hex::encode_to_slice(bytes, &mut output).unwrap();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn only_accept_signed_event_objects_and_strip_unsigned_extensions() {
        let key = SigningKey::from_bytes(&[1; 32]).unwrap();
        let author = hex(&key.verifying_key().to_bytes());
        let hash = Sha256::digest(json!([0, author, -1, 0, [], "{}"]).to_string());
        let id = hex(&hash);
        let sig = hex(&key.sign_raw(&hash, &[0; 32]).unwrap().to_bytes());
        let metadata = json!({"id":id, "pubkey":author, "created_at":-1, "kind":0, "tags":[],
                              "content":"{}", "sig":sig,"unsigned":"outside the signed payload"});
        let input = json!(["EVENT", metadata]).to_string();
        let Ok(Command::Event(mut checked)) = parse(&input, false) else {
            panic!("Expected a valid signed kind 0 event");
        };
        assert_eq!(checked.id, id);
        assert!(
            serde_json::to_value(&checked)
                .unwrap()
                .get("unsigned")
                .is_none()
        );
        for malformed in [r#"{"extra":[01]}"#, r#"{"name":"\q"}"#, "{} 0", "[]"] {
            checked.content = malformed.into();
            assert_eq!(
                checked.verify(),
                Err("invalid: metadata must be a JSON object")
            );
        }

        let positional = json!(["EVENT", [id, author, -1, 0, [], "{}", sig]]).to_string();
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
            r##"{"#t":[],"#t":[]}"##,
            r#"{"kinds":null}"#,
            r#"{"unknown":[]}"#,
        ] {
            let message = format!(r#"["REQ","test",{filter}]"#);
            assert!(matches!(parse(&message, false), Err(Rejection::Req(id,_)) if id == "test"));
        }
        let message = json!(["REQ","s",{"kinds":vec![1; MAX_FILTER_VALUES + 1]}]).to_string();
        assert!(matches!(parse(&message, false), Err(Rejection::Req(_, _))));
    }

    #[test]
    fn throttled_clients_can_close_and_receive_correlated_rejections() {
        assert!(matches!(parse(r#"["EVENT",{"id":"abc"}]"#, true),
                         Err(Rejection::Event(id, RATE_LIMITED)) if id == "abc"));
        assert!(
            matches!(parse(r#"["REQ","s",{}]"#, true), Err(Rejection::Req(id, RATE_LIMITED)) if id == "s")
        );
        let id = "雪".repeat(64);
        let close = json!(["CLOSE", id]).to_string();
        assert!(matches!(parse(&close, true), Ok(Command::Close(actual)) if actual == id));
        let long = json!(["REQ", "雪".repeat(65), {}]).to_string();
        assert!(matches!(parse(&long, false), Err(Rejection::Req(_, _))));
    }
}
