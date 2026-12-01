use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::mem::size_of;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use crate::json::quote;
use crate::protocol::{Command, Event, Filter, Rejection};

pub const MAX_SESSIONS: usize = 32;
const MAX_EVENTS: usize = 4096;
const MAX_RESIDENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SUBSCRIPTIONS: usize = 16;
const MAX_FILTER_BYTES: usize = 128 * 1024;
const MAX_REPLIES: usize = 512;
const MAX_REPLY_BYTES: usize = 2 * 1024 * 1024;
const LIVE_RESERVE_REPLIES: usize = 32;
const LIVE_RESERVE_BYTES: usize = 128 * 1024;
const RECENT_EPHEMERAL_IDS: usize = 1024;

// The reservation follows the event even after replacement, while a queued or
// in-flight response still holds its payload. Index overhead is charged
// conservatively for the same lifetime.
struct Stored {
    event: Event,
    payload_bytes: usize,
    charge: usize,
    budget: Arc<AtomicUsize>,
}

impl Drop for Stored {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.charge, Relaxed);
    }
}

impl Ord for Stored {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .event
            .created_at
            .cmp(&self.event.created_at)
            .then_with(|| self.event.id.cmp(&other.event.id))
    }
}

impl PartialOrd for Stored {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Stored {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Stored {}

type Posting = BTreeSet<Arc<Stored>>;
type Coordinate = (u16, String, String);

fn coordinate(event: &Event) -> Option<Coordinate> {
    let identifier = match event.kind {
        0 | 3 | 10000..=19999 => "",
        30000..=39999 => event.d_tag(),
        _ => return None,
    };
    Some((event.kind, event.pubkey.clone(), String::from(identifier)))
}

fn indexed_tags(event: &Event) -> impl Iterator<Item = (u8, &String)> {
    event.tags.iter().filter_map(|tag| {
        let [name] = tag.first()?.as_bytes() else {
            return None;
        };
        name.is_ascii_alphabetic().then_some((*name, tag.get(1)?))
    })
}

struct IndexedRow {
    row: Arc<Stored>,
    // Number of strong references owned by this store's indexes. A larger
    // count means there are also queued or in-flight deliveries.
    index_refs: usize,
}

struct Store {
    chronological: Posting,
    ids: BTreeMap<String, IndexedRow>,
    authors: BTreeMap<String, Posting>,
    kinds: BTreeMap<u16, Posting>,
    tags: BTreeMap<u8, BTreeMap<String, Posting>>,
    coordinates: BTreeMap<Coordinate, Arc<Stored>>,
}

impl Store {
    const fn new() -> Self {
        Self {
            chronological: Posting::new(),
            ids: BTreeMap::new(),
            authors: BTreeMap::new(),
            kinds: BTreeMap::new(),
            tags: BTreeMap::new(),
            coordinates: BTreeMap::new(),
        }
    }

    fn insert(&mut self, row: Arc<Stored>, address: Option<Coordinate>) {
        let event = &row.event;
        self.chronological.insert(row.clone());
        self.authors
            .entry(event.pubkey.clone())
            .or_default()
            .insert(row.clone());
        self.kinds
            .entry(event.kind)
            .or_default()
            .insert(row.clone());
        let mut index_refs = 4;
        for (name, value) in indexed_tags(event) {
            if self
                .tags
                .entry(name)
                .or_default()
                .entry(value.clone())
                .or_default()
                .insert(row.clone())
            {
                index_refs += 1;
            }
        }
        if let Some(address) = address {
            self.coordinates.insert(address, row.clone());
            index_refs += 1;
        }
        self.ids
            .insert(event.id.clone(), IndexedRow { row, index_refs });
    }

    fn remove(&mut self, row: &Arc<Stored>) {
        fn remove_posting<K: Ord>(index: &mut BTreeMap<K, Posting>, key: &K, row: &Arc<Stored>) {
            if let Some(set) = index.get_mut(key) {
                set.remove(row);
                if set.is_empty() {
                    index.remove(key);
                }
            }
        }

        let event = &row.event;
        self.chronological.remove(row);
        self.ids.remove(&event.id);
        remove_posting(&mut self.authors, &event.pubkey, row);
        remove_posting(&mut self.kinds, &event.kind, row);
        for (name, value) in indexed_tags(event) {
            if let Some(index) = self.tags.get_mut(&name) {
                remove_posting(index, value, row);
                if index.is_empty() {
                    self.tags.remove(&name);
                }
            }
        }
        if let Some(address) = coordinate(event) {
            self.coordinates.remove(&address);
        }
    }

    // Budget accounting is atomic, but an index key's (created_at, id) is immutable.
    #[allow(clippy::mutable_key_type)]
    fn history(&self, filters: &[Filter], capacity: usize) -> Posting {
        fn keep_newest(rows: &mut Posting, row: &Arc<Stored>, limit: usize) {
            if rows.len() == limit && rows.last().is_some_and(|last| row >= last) {
                return;
            }
            rows.insert(row.clone());
            if rows.len() > limit {
                rows.pop_last();
            }
        }

        let mut union = Posting::new();
        for filter in filters {
            let limit = capacity.min(filter.limit.unwrap_or(capacity));
            if limit == 0 {
                continue;
            }
            let mut matches = Posting::new();
            if let Some(ids) = &filter.ids {
                for row in ids
                    .iter()
                    .filter_map(|id| self.ids.get(id).map(|entry| &entry.row))
                {
                    if filter.matches(&row.event) {
                        keep_newest(&mut matches, row, limit);
                    }
                }
            } else {
                for posting in self.candidates(filter) {
                    for row in posting
                        .iter()
                        .filter(|r| filter.matches(&r.event))
                        .take(limit)
                    {
                        keep_newest(&mut matches, row, limit);
                    }
                }
            }
            for row in matches {
                keep_newest(&mut union, &row, capacity);
            }
        }
        union
    }

    fn candidates<'a>(&'a self, filter: &Filter) -> Vec<&'a Posting> {
        // Values of one filter field are ORed; pick the least expensive field
        // (AND) and verify its candidates against every constraint.
        let mut best = vec![&self.chronological];
        let mut cost = self.chronological.len();
        let mut consider = |postings: Vec<&'a Posting>| {
            let count = postings.iter().map(|set| set.len()).sum();
            if count < cost {
                best = postings;
                cost = count;
            }
        };
        if let Some(authors) = &filter.authors {
            consider(
                authors
                    .iter()
                    .filter_map(|key| self.authors.get(key))
                    .collect(),
            );
        }
        if let Some(kinds) = &filter.kinds {
            consider(
                kinds
                    .iter()
                    .filter_map(|kind| self.kinds.get(kind))
                    .collect(),
            );
        }
        for (tag, values) in &filter.tags {
            let Some(index) = self.tags.get(tag) else {
                return Vec::new();
            };
            consider(values.iter().filter_map(|value| index.get(value)).collect());
        }
        best
    }
}

pub struct Reply(Message);

enum Message {
    Event(Arc<str>, Arc<Stored>),
    Eose(Arc<str>),
    Ok(String, bool, &'static str),
    Closed(String, &'static str),
    Notice(&'static str),
}

impl Reply {
    pub fn to_json(&self) -> String {
        let (name, first): (&str, &str) = match &self.0 {
            Message::Event(sub, _) => ("EVENT", sub),
            Message::Eose(sub) => ("EOSE", sub),
            Message::Ok(id, ..) => ("OK", id),
            Message::Closed(sub, _) => ("CLOSED", sub),
            Message::Notice(reason) => ("NOTICE", reason),
        };
        let mut out = alloc::format!("[\"{name}\",");
        quote(&mut out, first);
        match &self.0 {
            Message::Event(_, row) => {
                out.push(',');
                row.event.write_json(&mut out);
            }
            Message::Ok(_, accepted, reason) => {
                out.push_str(if *accepted { ",true," } else { ",false," });
                quote(&mut out, reason);
            }
            Message::Closed(_, reason) => {
                out.push(',');
                quote(&mut out, reason);
            }
            Message::Eose(_) | Message::Notice(_) => (),
        }
        out.push(']');
        out
    }

    fn bytes(&self) -> usize {
        size_of::<Self>()
            + match &self.0 {
                Message::Event(sub, row) => sub.len() + row.payload_bytes,
                Message::Eose(sub) => sub.len(),
                Message::Ok(id, ..) | Message::Closed(id, _) => id.capacity(),
                Message::Notice(_) => 0,
            }
    }

    fn belongs_to_subscription(&self, id: &str) -> bool {
        match &self.0 {
            Message::Event(sub, _) | Message::Eose(sub) => sub.as_ref() == id,
            _ => false,
        }
    }
}

#[derive(Default)]
struct Session {
    subscriptions: BTreeMap<Arc<str>, (Vec<Filter>, usize)>,
    filter_bytes: usize,
    queue: VecDeque<Reply>,
    queued_bytes: usize,
    failed: bool,
}

impl Session {
    fn close(&mut self, id: &str) {
        if let Some((_, bytes)) = self.subscriptions.remove(id) {
            self.filter_bytes -= bytes;
        }
        self.queue.retain(|reply| {
            if reply.belongs_to_subscription(id) {
                self.queued_bytes -= reply.bytes();
                false
            } else {
                true
            }
        });
    }

    fn enqueue(&mut self, message: Message) {
        if self.failed {
            return;
        }
        let reply = Reply(message);
        if self.queue.len() >= MAX_REPLIES || self.queued_bytes + reply.bytes() > MAX_REPLY_BYTES {
            // A silent gap would invalidate every live subscription on this connection.
            *self = Self {
                failed: true,
                ..Self::default()
            };
            return;
        }
        self.queued_bytes += reply.bytes();
        self.queue.push_back(reply);
    }
}

pub struct Relay {
    store: Store,
    budget: Option<Arc<AtomicUsize>>,
    ephemeral_ids: BTreeSet<Arc<str>>,
    ephemeral_order: VecDeque<Arc<str>>,
    sessions: BTreeMap<usize, Session>,
    next_session: usize,
}

impl Relay {
    pub const fn new() -> Self {
        Self {
            store: Store::new(),
            budget: None,
            ephemeral_ids: BTreeSet::new(),
            ephemeral_order: VecDeque::new(),
            sessions: BTreeMap::new(),
            next_session: 0,
        }
    }

    pub fn connect(&mut self) -> Option<usize> {
        if self.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        while self.sessions.contains_key(&self.next_session) {
            self.next_session = self.next_session.wrapping_add(1);
        }
        let id = self.next_session;
        self.next_session = id.wrapping_add(1);
        self.sessions.insert(id, Session::default());
        Some(id)
    }

    pub fn disconnect(&mut self, id: usize) {
        self.sessions.remove(&id);
    }

    pub fn next(&mut self, id: usize) -> Result<Option<Reply>, ()> {
        let session = self.sessions.get_mut(&id).filter(|s| !s.failed).ok_or(())?;
        let next = session.queue.pop_front();
        if let Some(reply) = &next {
            session.queued_bytes -= reply.bytes();
        }
        Ok(next)
    }

    pub fn reject(&mut self, id: usize, error: Rejection) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        let response = match error {
            Rejection::Event(event, reason) => Message::Ok(event, false, reason),
            Rejection::Req(sub, reason) => {
                session.close(&sub);
                Message::Closed(sub, reason)
            }
            Rejection::Notice(reason) => Message::Notice(reason),
        };
        session.enqueue(response);
    }

    pub fn handle(&mut self, id: usize, command: Command) {
        let Some(session) = self.sessions.get_mut(&id).filter(|s| !s.failed) else {
            return;
        };
        match command {
            Command::Close(sub) => session.close(&sub),
            Command::Req(sub, filters) => {
                session.close(&sub);
                let bytes = sub.capacity()
                    + filters.iter().map(Filter::memory_bytes).sum::<usize>()
                    + (filters.capacity() - filters.len()) * size_of::<Filter>();
                if session.subscriptions.len() >= MAX_SUBSCRIPTIONS
                    || session.filter_bytes + bytes > MAX_FILTER_BYTES
                {
                    session.enqueue(Message::Closed(
                        sub,
                        "restricted: subscription capacity reached",
                    ));
                    return;
                }
                let sub: Arc<str> = Arc::from(sub);
                let eose_bytes = Reply(Message::Eose(sub.clone())).bytes();
                let slots =
                    MAX_REPLIES.saturating_sub(session.queue.len() + 1 + LIVE_RESERVE_REPLIES);
                for row in self.store.history(&filters, slots) {
                    let message = Message::Event(sub.clone(), row);
                    let reply = Reply(message);
                    if session.queued_bytes + reply.bytes() + eose_bytes
                        > MAX_REPLY_BYTES - LIVE_RESERVE_BYTES
                    {
                        break;
                    }
                    session.enqueue(reply.0);
                }
                session.enqueue(Message::Eose(sub.clone()));
                if !session.failed {
                    session.filter_bytes += bytes;
                    session.subscriptions.insert(sub, (filters, bytes));
                }
            }
            Command::Event(event) => {
                let event_id = event.id.clone();
                let outcome = self.admit(event);
                let (accepted, reason) = match &outcome {
                    Ok(Some(_)) => (true, ""),
                    Ok(None) => (true, "duplicate: already accepted"),
                    Err(reason) => (false, *reason),
                };
                self.sessions
                    .get_mut(&id)
                    .unwrap()
                    .enqueue(Message::Ok(event_id, accepted, reason));
                if let Ok(Some(row)) = outcome {
                    for session in self.sessions.values_mut().filter(|s| !s.failed) {
                        let matching: Vec<_> = session
                            .subscriptions
                            .iter()
                            .filter(|(_, (filters, _))| {
                                filters.iter().any(|f| f.matches(&row.event))
                            })
                            .map(|(sub, _)| sub.clone())
                            .collect();
                        for sub in matching {
                            session.enqueue(Message::Event(sub, row.clone()));
                        }
                    }
                }
            }
        }
    }

    fn admit(&mut self, event: Event) -> Result<Option<Arc<Stored>>, &'static str> {
        if self.store.ids.contains_key(&event.id) || self.ephemeral_ids.contains(event.id.as_str())
        {
            return Ok(None);
        }
        let ephemeral = (20000..30000).contains(&event.kind);
        let address = coordinate(&event);
        let previous = address
            .as_ref()
            .and_then(|key| self.store.coordinates.get(key));
        let outranks = |row: &Stored| {
            event.created_at > row.event.created_at
                || (event.created_at == row.event.created_at && event.id < row.event.id)
        };
        if previous.is_some_and(|row| !outranks(row)) {
            return Err("invalid: a newer event already exists at this address");
        }

        let payload_bytes = event.memory_bytes();
        let charge = if ephemeral {
            payload_bytes + 128
        } else {
            // Covers duplicated index keys, B-tree nodes (including singleton
            // postings), and the address index's optional d-tag copy.
            2048 + 3 * payload_bytes + 512 * indexed_tags(&event).count()
        };
        let budget = self
            .budget
            .get_or_insert_with(|| Arc::new(AtomicUsize::new(0)));
        let mut bytes = budget.load(Relaxed) + charge;
        let mut count = self.store.ids.len() + usize::from(!ephemeral);
        let mut victims = Vec::new();
        let reclaim = |row: &Arc<Stored>| {
            if Arc::strong_count(row) == self.store.ids[&row.event.id].index_refs {
                row.charge
            } else {
                0
            }
        };

        if let Some(row) = previous {
            bytes -= reclaim(row);
            count -= 1;
            victims.push(row.clone());
        }
        // Plan the entire eviction before changing any index: pinned history,
        // or an event older than the retention window, may prevent admission.
        if !ephemeral && (count > MAX_EVENTS || bytes > MAX_RESIDENT_BYTES) {
            for row in self.store.chronological.iter().rev() {
                if !outranks(row) {
                    break;
                }
                if previous.is_some_and(|old| Arc::ptr_eq(old, row)) {
                    continue;
                }
                let released = reclaim(row);
                if released == 0 && count <= MAX_EVENTS {
                    continue;
                }
                count -= 1;
                bytes -= released;
                victims.push(row.clone());
                if count <= MAX_EVENTS && bytes <= MAX_RESIDENT_BYTES {
                    break;
                }
            }
        }
        if count > MAX_EVENTS || bytes > MAX_RESIDENT_BYTES {
            return Err("error: insufficient space in the event retention window");
        }
        for row in victims {
            self.store.remove(&row);
        }
        budget.fetch_add(charge, Relaxed);
        let row = Arc::new(Stored {
            event,
            payload_bytes,
            charge,
            budget: budget.clone(),
        });
        if ephemeral {
            let id: Arc<str> = Arc::from(row.event.id.as_str());
            self.ephemeral_ids.insert(id.clone());
            self.ephemeral_order.push_back(id);
            if self.ephemeral_order.len() > RECENT_EPHEMERAL_IDS {
                let oldest = self.ephemeral_order.pop_front().unwrap();
                self.ephemeral_ids.remove(&oldest);
            }
        } else {
            self.store.insert(row.clone(), address);
        }
        Ok(Some(row))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn event(sequence: usize, kind: u16) -> Event {
        Event {
            id: format!("{sequence:064x}"),
            pubkey: "0".repeat(64),
            created_at: sequence as i64,
            kind,
            tags: Vec::new(),
            content: String::new(),
            sig: "0".repeat(128),
        }
    }

    #[test]
    fn full_store_of_replaceable_events_keeps_accepting_recent_events() {
        let mut relay = Relay::new();
        for sequence in 1..=MAX_EVENTS {
            let mut row = event(sequence, 10001);
            row.pubkey.clone_from(&row.id);
            relay.admit(row).unwrap();
        }
        assert!(relay.admit(event(0, 1)).is_err());
        relay.admit(event(MAX_EVENTS + 1, 1)).unwrap();
        let oldest = event(1, 10001).id;
        assert_eq!(relay.store.ids.len(), MAX_EVENTS);
        assert!(!relay.store.ids.contains_key(&oldest));
        assert!(!relay.store.authors.contains_key(&oldest));
        assert_eq!(relay.store.coordinates.len(), MAX_EVENTS - 1);
        assert_eq!(relay.store.kinds[&10001].len(), MAX_EVENTS - 1);
    }

    #[test]
    fn admission_under_pressure_is_atomic_while_delivery_references_are_pinned() {
        let mut relay = Relay::new();
        let mut pinned = VecDeque::new();
        for sequence in 1..MAX_EVENTS {
            let mut e = event(sequence, 1);
            e.content = "x".repeat(32 * 1024);
            let Ok(Some(row)) = relay.admit(e) else { break };
            pinned.push_back(row);
        }
        let retained = pinned.len();
        assert!(retained < MAX_EVENTS - 1);
        assert_eq!(relay.store.ids.len(), retained);
        let oldest = pinned.pop_front().unwrap().event.id.clone();
        let mut recent = event(MAX_EVENTS, 1);
        recent.content = "x".repeat(32 * 1024);
        relay.admit(recent).unwrap();
        assert_eq!(relay.store.ids.len(), retained);
        assert!(!relay.store.ids.contains_key(&oldest));
        assert!(relay.budget.as_ref().unwrap().load(Relaxed) <= MAX_RESIDENT_BYTES);
    }

    #[test]
    fn replacement_keeps_inflight_payload_charged_until_transport_drops_it() {
        let mut relay = Relay::new();
        let old = relay.admit(event(1, 0)).unwrap().unwrap();
        let current = relay.admit(event(2, 0)).unwrap().unwrap();
        let budget = relay.budget.as_ref().unwrap();
        assert_eq!(relay.store.ids.len(), 1);
        assert_eq!(budget.load(Relaxed), old.charge + current.charge);
        drop(old);
        assert_eq!(budget.load(Relaxed), current.charge);
    }

    #[test]
    fn bounded_replay_leaves_space_for_live_messages_after_eose() {
        let mut relay = Relay::new();
        for sequence in 1..=MAX_REPLIES {
            relay.admit(event(sequence, 1)).unwrap();
        }
        let reader = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        relay.handle(reader, Command::Req("s".into(), vec![Filter::default()]));
        relay.handle(writer, Command::Event(event(MAX_REPLIES + 1, 1)));
        let history = MAX_REPLIES - LIVE_RESERVE_REPLIES - 1;
        for sequence in (MAX_REPLIES - history + 1..=MAX_REPLIES).rev() {
            let Message::Event(_, row) = relay.next(reader).unwrap().unwrap().0 else {
                panic!()
            };
            assert_eq!(row.event.created_at, sequence as i64);
        }
        assert!(matches!(
            relay.next(reader).unwrap().unwrap().0,
            Message::Eose(_)
        ));
        assert!(
            matches!(relay.next(reader).unwrap().unwrap().0, Message::Event(_, row) if row.event.created_at == (MAX_REPLIES+1) as i64)
        );
        assert!(relay.next(reader).unwrap().is_none());
    }

    #[test]
    fn rejecting_replacement_cancels_pending_and_live_delivery() {
        let mut relay = Relay::new();
        let reader = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        relay.admit(event(1, 1)).unwrap();
        relay.handle(reader, Command::Req("s".into(), vec![Filter::default()]));
        relay.reject(
            reader,
            Rejection::Req("s".into(), "invalid: malformed filter"),
        );
        relay.handle(writer, Command::Event(event(2, 1)));
        assert_eq!(
            relay.next(reader).unwrap().unwrap().to_json(),
            r#"["CLOSED","s","invalid: malformed filter"]"#
        );
        assert!(relay.next(reader).unwrap().is_none());
        assert_eq!(relay.sessions[&reader].queued_bytes, 0);
        assert_eq!(relay.sessions[&reader].filter_bytes, 0);
    }

    #[test]
    fn slow_reader_releases_subscription_and_queues_without_affecting_other_sessions() {
        let mut relay = Relay::new();
        let slow = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        relay.handle(slow, Command::Req("s".into(), vec![Filter::default()]));
        for n in 0..MAX_REPLIES {
            relay.handle(writer, Command::Event(event(n, 20001)));
            assert!(matches!(
                relay.next(writer).unwrap().unwrap().0,
                Message::Ok(_, true, _)
            ));
        }
        assert!(relay.next(slow).is_err());
        assert!(relay.sessions[&slow].subscriptions.is_empty());
        assert_eq!(relay.budget.as_ref().unwrap().load(Relaxed), 0);
        relay.disconnect(slow);
        assert!(relay.next(writer).unwrap().is_none());
    }
}
