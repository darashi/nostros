use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::cmp::{Ordering, Reverse};
use core::mem::{size_of, size_of_val};
use core::ops::Bound::{Excluded, Unbounded};
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use nostrwire::{
    ClientMessage, Event, Filter, Filters, KindClass, RelayMessage, SortedSet, SubscriptionId, Tag,
    TagName,
};

const MAX_EVENTS: usize = 4096;
pub(crate) const MAX_RESIDENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SUBSCRIPTIONS: usize = 50;
const MAX_FILTER_BYTES: usize = 1024 * 1024;
// A filter returns at most this many stored events, with or without its own `limit`.
const MAX_FILTER_LIMIT: usize = 500;
const MAX_REPLIES: usize = 512;
const MAX_REPLY_BYTES: usize = 2 * 1024 * 1024;
const LIVE_RESERVE_REPLIES: usize = 32;
const LIVE_RESERVE_BYTES: usize = 128 * 1024;
// History replay fills the queue up to these marks, leaving the reserve to live traffic.
const REPLAY_REPLIES: usize = MAX_REPLIES - LIVE_RESERVE_REPLIES;
const REPLAY_BYTES: usize = MAX_REPLY_BYTES - LIVE_RESERVE_BYTES;
const RECENT_EPHEMERAL_IDS: usize = 1024;

// The reservation follows the event even after replacement, while a queued or
// in-flight response still holds its payload. Index overhead is charged
// conservatively for the same lifetime.
struct Stored {
    event: Arc<Event>,
    // Admission order, which separates a subscription's history from its live events.
    sequence: u64,
    payload_bytes: usize,
    charge: usize,
    budget: Arc<AtomicUsize>,
}

impl Drop for Stored {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.charge, Relaxed);
    }
}

// Indexes walk events newest first; equal timestamps put the smaller ID first.
trait Key {
    fn key(&self) -> (Reverse<i64>, &[u8; 32]);
}

impl Key for Stored {
    fn key(&self) -> (Reverse<i64>, &[u8; 32]) {
        (Reverse(self.event.created_at), &self.event.id)
    }
}

// A replay cursor names the last event sent by value, so it pins no payload and
// survives that event's removal.
struct Position {
    created_at: i64,
    id: [u8; 32],
}

impl Key for Position {
    fn key(&self) -> (Reverse<i64>, &[u8; 32]) {
        (Reverse(self.created_at), &self.id)
    }
}

impl Ord for dyn Key + '_ {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for dyn Key + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for dyn Key + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for dyn Key + '_ {}

impl<'a> Borrow<dyn Key + 'a> for Arc<Stored> {
    fn borrow(&self) -> &(dyn Key + 'a) {
        &**self
    }
}

impl Ord for Stored {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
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
type Coordinate = (u16, [u8; 32], String);

fn coordinate(event: &Event) -> Option<Coordinate> {
    let identifier = match KindClass::of(event.kind) {
        KindClass::Replaceable => "",
        KindClass::Addressable => event
            .tags
            .iter()
            .find(|tag| tag.name() == "d")
            .and_then(|tag| tag.values().first())
            .map_or("", String::as_str),
        _ => return None,
    };
    Some((event.kind, event.pubkey, String::from(identifier)))
}

fn indexed_tags(event: &Event) -> impl Iterator<Item = (TagName, &String)> {
    event
        .tags
        .iter()
        .filter_map(|tag| Some((TagName::new(tag.name()).ok()?, tag.values().first()?)))
}

fn event_bytes(event: &Event) -> usize {
    size_of::<Event>()
        + event.content.capacity()
        + event.tags.capacity() * size_of::<Tag>()
        + event
            .tags
            .iter()
            .map(|tag| {
                // Tag exposes a slice. Allow for its backing vector's spare capacity.
                tag.len().next_power_of_two().max(4) * size_of::<String>()
                    + tag.iter().map(String::capacity).sum::<usize>()
            })
            .sum::<usize>()
}

// A B-tree node holds up to 11 entries. Allow for half-full nodes, the root
// and the child pointers of internal nodes when estimating resident filters.
fn tree_bytes<T>(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    (1 + len / 5) * (11 * size_of::<T>() + 14 * size_of::<usize>())
}

fn filter_bytes(filter: &Filter) -> usize {
    filter.ids.as_deref().map_or(0, size_of_val)
        + filter.authors.as_deref().map_or(0, size_of_val)
        + filter.kinds.as_deref().map_or(0, size_of_val)
        + tree_bytes::<(TagName, SortedSet<String>)>(filter.tags.len())
        + filter
            .tags
            .values()
            .map(|values| {
                size_of_val(&values[..]) + values.iter().map(String::capacity).sum::<usize>()
            })
            .sum::<usize>()
}

struct IndexedRow {
    row: Arc<Stored>,
    // Number of strong references owned by this store's indexes. A larger
    // count means there are also queued or in-flight deliveries.
    index_refs: usize,
}

struct Store {
    chronological: Posting,
    ids: BTreeMap<[u8; 32], IndexedRow>,
    authors: BTreeMap<[u8; 32], Posting>,
    kinds: BTreeMap<u16, Posting>,
    tags: BTreeMap<TagName, BTreeMap<String, Posting>>,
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
            .entry(event.pubkey)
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
        self.ids.insert(event.id, IndexedRow { row, index_refs });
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

    // The next `size` events of a replay, newest first. Each filter contributes
    // its own newest matches up to its unspent limit; the walk skips events
    // admitted after the request, which go out live instead.
    // Budget accounting is atomic, but an index key's (created_at, id) is immutable.
    #[allow(clippy::mutable_key_type)]
    fn page(&self, filters: &[Filter], replay: &Replay, size: usize) -> Posting {
        fn keep_newest(rows: &mut Posting, row: &Arc<Stored>, limit: usize) {
            if rows.len() == limit && rows.last().is_some_and(|last| row >= last) {
                return;
            }
            rows.insert(row.clone());
            if rows.len() > limit {
                rows.pop_last();
            }
        }

        let start = match &replay.after {
            Some(position) => Excluded(position as &dyn Key),
            None => Unbounded,
        };
        let unsent = |row: &Arc<Stored>| {
            replay
                .after
                .as_ref()
                .is_none_or(|position| (**row).key() > position.key())
        };
        let mut union = Posting::new();
        for (filter, &remaining) in filters.iter().zip(&replay.remaining) {
            let limit = remaining.min(size);
            if limit == 0 {
                continue;
            }
            let wanted = |row: &&Arc<Stored>| {
                row.sequence < replay.admitted_before && filter.matches(&row.event)
            };
            let mut matches = Posting::new();
            if let Some(ids) = &filter.ids {
                for row in ids
                    .iter()
                    .filter_map(|id| self.ids.get(id).map(|entry| &entry.row))
                    .filter(|row| unsent(row))
                    .filter(wanted)
                {
                    keep_newest(&mut matches, row, limit);
                }
            } else {
                for posting in self.candidates(filter) {
                    for row in posting
                        .range::<dyn Key, _>((start, Unbounded))
                        .filter(wanted)
                        .take(limit)
                    {
                        keep_newest(&mut matches, row, limit);
                    }
                }
            }
            for row in matches {
                keep_newest(&mut union, &row, size);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryError {
    QueueFull,
    Overloaded,
}

// Pending events pin their storage charge until they leave the queue.
enum Reply {
    Event(SubscriptionId, Arc<Stored>),
    Message(RelayMessage),
}

impl Reply {
    fn into_message(self) -> RelayMessage {
        match self {
            Self::Event(sub, row) => RelayMessage::event(sub, row.event.clone()),
            Self::Message(message) => message,
        }
    }

    fn bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Event(sub, row) => sub.len() + row.payload_bytes,
                Self::Message(RelayMessage::Eose { subscription, .. }) => subscription.len(),
                Self::Message(RelayMessage::Closed {
                    subscription,
                    message,
                    ..
                }) => subscription.len() + message.capacity(),
                Self::Message(RelayMessage::Ok { message, .. } | RelayMessage::Notice(message)) => {
                    message.capacity()
                }
                Self::Message(_) => unreachable!("unexpected relay response"),
            }
    }

    fn belongs_to_subscription(&self, id: &str) -> bool {
        match self {
            Self::Event(sub, _)
            | Self::Message(RelayMessage::Eose {
                subscription: sub, ..
            }) => sub == id,
            Self::Message(_) => false,
        }
    }
}

struct Subscription {
    filters: Filters,
    // Memory charged against the connection's filter budget.
    bytes: usize,
    phase: Phase,
}

enum Phase {
    // History still to send. Pages join the queue as it drains, and `EOSE`
    // follows the last one.
    Replaying(Replay),
    // `EOSE` is queued; only events admitted since the request remain.
    Live,
}

// A resumable walk over the history a request had when it arrived. Events
// admitted later go out live, before or after `EOSE`, and never through the
// walk, so each event reaches a subscription once.
struct Replay {
    // The last event queued; the walk resumes just past it.
    after: Option<Position>,
    // Each filter's unspent limit.
    remaining: Vec<usize>,
    admitted_before: u64,
}

impl Replay {
    fn advance(&mut self, filters: &[Filter], row: &Stored) {
        for (filter, remaining) in filters.iter().zip(&mut self.remaining) {
            if *remaining > 0 && filter.matches(&row.event) {
                *remaining -= 1;
            }
        }
        self.after = Some(Position {
            created_at: row.event.created_at,
            id: row.event.id,
        });
    }
}

#[derive(Default)]
struct Session {
    subscriptions: BTreeMap<SubscriptionId, Subscription>,
    filter_bytes: usize,
    queue: VecDeque<Reply>,
    queued_bytes: usize,
    // The replaying subscription served last, so the next refill starts after it.
    rotation: Option<SubscriptionId>,
    failure: Option<DeliveryError>,
}

impl Session {
    fn close(&mut self, id: &str) {
        if let Some(subscription) = self.subscriptions.remove(id) {
            self.filter_bytes -= subscription.bytes;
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

    fn enqueue(&mut self, reply: Reply) {
        if self.failure.is_some() {
            return;
        }
        if self.queue.len() >= MAX_REPLIES || self.queued_bytes + reply.bytes() > MAX_REPLY_BYTES {
            // A silent gap would invalidate every live subscription on this connection.
            self.fail(DeliveryError::QueueFull);
            return;
        }
        if self.queue.len() == self.queue.capacity()
            && (crate::heap::under_pressure() || self.queue.try_reserve(1).is_err())
        {
            self.fail(DeliveryError::Overloaded);
            return;
        }
        self.queued_bytes += reply.bytes();
        self.queue.push_back(reply);
    }

    fn fail(&mut self, error: DeliveryError) {
        *self = Self {
            failure: Some(error),
            ..Self::default()
        };
    }

    fn next(
        &mut self,
        store: &Store,
        under_pressure: bool,
    ) -> Result<Option<RelayMessage>, DeliveryError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if under_pressure {
            if self.queue.is_empty()
                && !self
                    .subscriptions
                    .values()
                    .any(|sub| matches!(sub.phase, Phase::Replaying(_)))
            {
                // Free the queue's old backing store and preserve idle live subscriptions.
                self.queue = VecDeque::new();
                return Ok(None);
            }
            self.fail(DeliveryError::Overloaded);
            return Err(DeliveryError::Overloaded);
        }
        self.refill(store, false);
        let next = self.queue.pop_front();
        if let Some(reply) = &next {
            self.queued_bytes -= reply.bytes();
        }
        Ok(next.map(Reply::into_message))
    }

    // Queues history pages round-robin across replaying subscriptions, each
    // taking an equal share of the messages and bytes left above the live
    // reserve. Unless `eager`, this waits until the queue is half drained, so
    // pages stay large.
    fn refill(&mut self, store: &Store, eager: bool) {
        if self.failure.is_some()
            || !eager
                && (self.queue.len() * 2 > REPLAY_REPLIES || self.queued_bytes * 2 > REPLAY_BYTES)
        {
            return;
        }
        let mut order: Vec<SubscriptionId> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| matches!(s.phase, Phase::Replaying(_)))
            .map(|(sub, _)| sub.clone())
            .collect();
        if let Some(last) = &self.rotation {
            let served = order.partition_point(|sub| sub <= last);
            order.rotate_left(served);
        }
        let mut left = order.len();
        for sub in order {
            let room = REPLAY_REPLIES.saturating_sub(self.queue.len());
            if room == 0 {
                break;
            }
            let bytes = REPLAY_BYTES.saturating_sub(self.queued_bytes) / left;
            self.replay(store, &sub, (room / left).max(1), bytes);
            left -= 1;
            self.rotation = Some(sub);
        }
    }

    // Queues up to `size` more history events for `sub` within `bytes`, then
    // `EOSE` once the walk is done. The first event may exceed `bytes` if the
    // queue's room takes it, so every turn makes progress.
    #[allow(clippy::mutable_key_type)]
    fn replay(&mut self, store: &Store, sub: &SubscriptionId, size: usize, bytes: usize) {
        let Some(subscription) = self.subscriptions.get_mut(sub) else {
            return;
        };
        let Phase::Replaying(replay) = &mut subscription.phase else {
            return;
        };
        let page = store.page(&subscription.filters, replay, size);
        let mut done = page.len() < size;
        let mut spent = 0;
        for row in page {
            let reply = Reply::Event(sub.clone(), row.clone());
            spent += reply.bytes();
            if spent > bytes && spent > reply.bytes()
                || self.queued_bytes + reply.bytes() > REPLAY_BYTES
            {
                done = false;
                break;
            }
            replay.advance(&subscription.filters, &row);
            self.queued_bytes += reply.bytes();
            self.queue.push_back(reply);
        }
        let eose = Reply::Message(RelayMessage::eose(sub.clone()));
        if (done || replay.remaining.iter().all(|&n| n == 0))
            && self.queue.len() < REPLAY_REPLIES
            && self.queued_bytes + eose.bytes() <= REPLAY_BYTES
        {
            self.queued_bytes += eose.bytes();
            self.queue.push_back(eose);
            subscription.phase = Phase::Live;
        }
    }
}

pub struct Stats {
    pub sessions: usize,
    pub subscriptions: usize,
    pub events: usize,
    pub event_bytes: usize,
    pub accepted: u64,
    pub rejected: u64,
}

pub struct Relay {
    store: Store,
    budget: Option<Arc<AtomicUsize>>,
    ephemeral_ids: BTreeSet<[u8; 32]>,
    ephemeral_order: VecDeque<[u8; 32]>,
    sessions: BTreeMap<usize, Session>,
    next_session: usize,
    admitted: u64,
    rejected: u64,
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
            admitted: 0,
            rejected: 0,
        }
    }

    pub fn connect(&mut self) -> Option<usize> {
        if crate::heap::under_pressure() {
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

    pub fn stats(&self) -> Stats {
        Stats {
            sessions: self.sessions.len(),
            subscriptions: self.sessions.values().map(|s| s.subscriptions.len()).sum(),
            events: self.store.ids.len(),
            event_bytes: self.budget.as_ref().map_or(0, |b| b.load(Relaxed)),
            accepted: self.admitted,
            rejected: self.rejected,
        }
    }

    pub fn next(&mut self, id: usize) -> Result<Option<RelayMessage>, DeliveryError> {
        let session = self.sessions.get_mut(&id).ok_or(DeliveryError::QueueFull)?;
        session.next(&self.store, crate::heap::under_pressure())
    }

    pub fn reject(&mut self, id: usize, error: RelayMessage) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        if let RelayMessage::Closed { subscription, .. } = &error {
            session.close(subscription);
        }
        self.rejected += u64::from(matches!(
            error,
            RelayMessage::Ok {
                accepted: false,
                ..
            }
        ));
        session.enqueue(Reply::Message(error));
    }

    pub fn handle(&mut self, id: usize, command: ClientMessage) {
        let Some(session) = self.sessions.get_mut(&id).filter(|s| s.failure.is_none()) else {
            return;
        };
        match command {
            ClientMessage::Close(sub) => session.close(&sub),
            ClientMessage::Req {
                subscription: sub,
                filters,
            } => {
                session.close(&sub);
                let bytes = sub.len()
                    + filters.iter().map(filter_bytes).sum::<usize>()
                    + filters.capacity() * size_of::<Filter>()
                    + size_of::<Subscription>()
                    + filters.len() * size_of::<usize>()
                    + size_of::<Position>();
                if session.subscriptions.len() >= MAX_SUBSCRIPTIONS
                    || session.filter_bytes + bytes > MAX_FILTER_BYTES
                {
                    session.enqueue(Reply::Message(RelayMessage::closed(
                        sub,
                        "restricted: subscription capacity reached",
                    )));
                    return;
                }
                let replay = Replay {
                    after: None,
                    remaining: filters
                        .iter()
                        .map(|f| {
                            f.limit.map_or(MAX_FILTER_LIMIT, |n| {
                                n.min(MAX_FILTER_LIMIT as u64) as usize
                            })
                        })
                        .collect(),
                    admitted_before: self.admitted,
                };
                session.filter_bytes += bytes;
                session.subscriptions.insert(
                    sub,
                    Subscription {
                        filters,
                        bytes,
                        phase: Phase::Replaying(replay),
                    },
                );
                session.refill(&self.store, true);
            }
            ClientMessage::Event(event) => {
                let event_id = event.id;
                let outcome = self.admit(event);
                let (accepted, reason) = match &outcome {
                    Ok(Some(_)) => (true, ""),
                    Ok(None) => (true, "duplicate: already accepted"),
                    Err(reason) => (false, *reason),
                };
                self.rejected += u64::from(!accepted);
                self.sessions
                    .get_mut(&id)
                    .unwrap()
                    .enqueue(Reply::Message(RelayMessage::ok(event_id, accepted, reason)));
                if let Ok(Some(row)) = outcome {
                    for session in self.sessions.values_mut().filter(|s| s.failure.is_none()) {
                        let matching: Vec<_> = session
                            .subscriptions
                            .iter()
                            .filter(|(_, s)| s.filters.matches(&row.event))
                            .map(|(sub, _)| sub.clone())
                            .collect();
                        for sub in matching {
                            session.enqueue(Reply::Event(sub, row.clone()));
                        }
                    }
                }
            }
            _ => session.enqueue(Reply::Message(crate::protocol::unsupported_command())),
        }
    }

    fn admit(&mut self, event: Event) -> Result<Option<Arc<Stored>>, &'static str> {
        if self.store.ids.contains_key(&event.id) || self.ephemeral_ids.contains(&event.id) {
            return Ok(None);
        }
        let ephemeral = KindClass::of(event.kind) == KindClass::Ephemeral;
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

        let payload_bytes = event_bytes(&event);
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
            event: Arc::new(event),
            sequence: self.admitted,
            payload_bytes,
            charge,
            budget: budget.clone(),
        });
        self.admitted += 1;
        if ephemeral {
            let id = row.event.id;
            self.ephemeral_ids.insert(id);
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
    fn id(sequence: usize) -> [u8; 32] {
        let mut id = [0; 32];
        id[24..].copy_from_slice(&(sequence as u64).to_be_bytes());
        id
    }

    fn event(sequence: usize, kind: u16) -> Event {
        Event {
            id: id(sequence),
            pubkey: [0; 32],
            created_at: sequence as i64,
            kind,
            tags: Vec::new(),
            content: String::new(),
            sig: [0; 64],
        }
    }

    #[test]
    fn full_store_of_replaceable_events_keeps_accepting_recent_events() {
        let mut relay = Relay::new();
        for sequence in 1..=MAX_EVENTS {
            let mut row = event(sequence, 10001);
            row.pubkey = row.id;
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
        let oldest = pinned.pop_front().unwrap().event.id;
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

    // Replies until the queue is empty, as (subscription, Some(created_at)) for
    // events and (subscription, None) for EOSE.
    fn drain(relay: &mut Relay, id: usize) -> Vec<(String, Option<i64>)> {
        let mut replies = Vec::new();
        while let Some(reply) = relay.next(id).unwrap() {
            replies.push(match reply {
                RelayMessage::Event {
                    subscription,
                    event,
                } => (String::from(&*subscription), Some(event.created_at)),
                RelayMessage::Eose { subscription, .. } => (String::from(&*subscription), None),
                _ => panic!("unexpected {}", reply.to_json()),
            });
        }
        replies
    }

    // What one subscription received: its events in order and whether EOSE came last.
    fn received(replies: &[(String, Option<i64>)], sub: &str) -> (Vec<i64>, bool) {
        let mine: Vec<_> = replies.iter().filter(|(s, _)| s == sub).collect();
        let eose = mine.iter().filter(|(_, at)| at.is_none()).count();
        let complete = eose == 1 && mine.last().is_some_and(|(_, at)| at.is_none());
        (mine.iter().filter_map(|(_, at)| *at).collect(), complete)
    }

    fn newest_first(range: core::ops::RangeInclusive<usize>) -> Vec<i64> {
        range.rev().map(|n| n as i64).collect()
    }

    fn kinds(kinds: &[u16], limit: Option<usize>) -> Filter {
        Filter {
            kinds: Some(kinds.iter().copied().collect()),
            limit: limit.map(|n| n as u64),
            ..Filter::default()
        }
    }

    #[test]
    fn subscription_budget_counts_packed_filter_values() {
        let mut relay = Relay::new();
        let reader = relay.connect().unwrap();
        // Each set uses 64 KiB, plus the subscription's bookkeeping.
        let filter = Filter {
            kinds: Some((0..32_768).collect()),
            limit: Some(0),
            ..Filter::default()
        };
        let request = |n| {
            ClientMessage::req(
                SubscriptionId::new(format!("s{n}")).unwrap(),
                vec![filter.clone()],
            )
        };
        for n in 0..16 {
            relay.handle(reader, request(n));
        }
        assert_eq!(relay.stats().subscriptions, 15);
        assert!(!relay.sessions[&reader].subscriptions.contains_key("s15"));
        relay.handle(
            reader,
            ClientMessage::close(SubscriptionId::new("s0").unwrap()),
        );
        relay.handle(reader, request(15));
        assert!(relay.sessions[&reader].subscriptions.contains_key("s15"));
    }

    // Events 1..=n spread round-robin over `classes` regular kinds, and one
    // filter per kind, so a subscription can replay more than a filter's cap.
    fn admit_spread(relay: &mut Relay, n: usize, classes: usize) {
        for sequence in 1..=n {
            relay
                .admit(event(sequence, 1000 + (sequence % classes) as u16))
                .unwrap();
        }
    }

    fn spread(classes: usize) -> Vec<Filter> {
        (0..classes as u16)
            .map(|class| kinds(&[1000 + class], None))
            .collect()
    }

    // The budget holds exactly the stored events once no delivery pins any.
    fn assert_nothing_pinned(relay: &Relay) {
        let stored: usize = relay.store.ids.values().map(|e| e.row.charge).sum();
        assert_eq!(relay.budget.as_ref().unwrap().load(Relaxed), stored);
    }

    #[test]
    fn replay_pages_the_whole_history_and_leaves_room_for_live_events() {
        let mut relay = Relay::new();
        let stored = MAX_REPLIES + 100;
        admit_spread(&mut relay, stored, 2);
        let reader = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("s").unwrap(), spread(2)),
        );
        // Only one queue's worth of history is pinned at a time.
        assert!(relay.sessions[&reader].queue.len() <= MAX_REPLIES - LIVE_RESERVE_REPLIES);
        relay.handle(writer, ClientMessage::Event(event(stored + 1, 1000)));
        let replies = drain(&mut relay, reader);
        let (events, complete) = received(&replies, "s");
        assert!(complete);
        // The live event joins the queue behind the first page, ahead of EOSE.
        let mut expected = newest_first(1..=stored);
        expected.insert(MAX_REPLIES - LIVE_RESERVE_REPLIES, (stored + 1) as i64);
        assert_eq!(events, expected);
        assert_nothing_pinned(&relay);
    }

    #[test]
    fn each_filter_returns_at_most_the_newest_500_events() {
        let mut relay = Relay::new();
        for sequence in 1..=700 {
            relay.admit(event(sequence, 1)).unwrap();
        }
        let reader = relay.connect().unwrap();
        for (sub, limit, oldest) in [
            ("none", None, 201),
            ("over", Some(1000), 201),
            ("ten", Some(10), 691),
        ] {
            relay.handle(
                reader,
                ClientMessage::req(SubscriptionId::new(sub).unwrap(), vec![kinds(&[1], limit)]),
            );
            let replies = drain(&mut relay, reader);
            assert_eq!(
                received(&replies, sub),
                (newest_first(oldest..=700), true),
                "{sub}"
            );
        }
    }

    #[test]
    fn filters_in_one_request_are_capped_independently() {
        let mut relay = Relay::new();
        admit_spread(&mut relay, 1000, 2);
        let reader = relay.connect().unwrap();
        // The even events, all 500 of kind 1000, and the newest 500 of either kind.
        let filters = vec![kinds(&[1000], None), kinds(&[1000, 1001], None)];
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("s").unwrap(), filters),
        );
        let replies = drain(&mut relay, reader);
        let expected: Vec<_> = newest_first(1..=1000)
            .into_iter()
            .filter(|&n| n > 500 || n % 2 == 0)
            .collect();
        assert_eq!(expected.len(), 750);
        assert_eq!(received(&replies, "s"), (expected, true));
    }

    #[test]
    fn back_to_back_requests_each_get_their_whole_history() {
        let mut relay = Relay::new();
        admit_spread(&mut relay, 600, 2);
        let reader = relay.connect().unwrap();
        relay.handle(
            reader,
            ClientMessage::req(
                SubscriptionId::new("odd").unwrap(),
                vec![kinds(&[1001], None)],
            ),
        );
        // Two filters of 275 each make 550, more than a page.
        let newest = vec![kinds(&[1000], Some(275)), kinds(&[1001], Some(275))];
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("all").unwrap(), newest),
        );
        let replies = drain(&mut relay, reader);
        let odd: Vec<_> = (1..=600).rev().filter(|n| n % 2 == 1).collect();
        assert_eq!(received(&replies, "odd"), (odd, true));
        assert_eq!(received(&replies, "all"), (newest_first(51..=600), true));
    }

    #[test]
    fn request_behind_a_full_queue_still_gets_its_whole_history() {
        let mut relay = Relay::new();
        admit_spread(&mut relay, 1000, 2);
        let reader = relay.connect().unwrap();
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("big").unwrap(), spread(2)),
        );
        assert!(relay.next(reader).unwrap().is_some());
        relay.handle(
            reader,
            ClientMessage::req(
                SubscriptionId::new("late").unwrap(),
                vec![kinds(&[1000, 1001], Some(300))],
            ),
        );
        let replies = drain(&mut relay, reader);
        assert_eq!(received(&replies, "big"), (newest_first(1..=999), true));
        assert_eq!(received(&replies, "late"), (newest_first(701..=1000), true));
    }

    #[test]
    fn replaying_subscriptions_take_turns() {
        let mut relay = Relay::new();
        admit_spread(&mut relay, 2000, 4);
        let reader = relay.connect().unwrap();
        for sub in ["a", "b", "c"] {
            relay.handle(
                reader,
                ClientMessage::req(SubscriptionId::new(sub).unwrap(), spread(4)),
            );
        }
        let replies = drain(&mut relay, reader);
        let first = |sub: &str| replies.iter().position(|(s, _)| s == sub).unwrap();
        let eose = |sub: &str| {
            replies
                .iter()
                .position(|r| *r == (sub.into(), None))
                .unwrap()
        };
        // "a" took the empty queue. From then on the three share each refill,
        // so while all three replay, none gets more than one share ahead.
        let page = MAX_REPLIES - LIVE_RESERVE_REPLIES;
        assert!(first("b") <= page && first("c") <= page * 3 / 2);
        let shared = &replies[first("c")..eose("a")];
        let counts = ["a", "b", "c"].map(|sub| shared.iter().filter(|(s, _)| s == sub).count());
        let spread = counts.iter().max().unwrap() - counts.iter().min().unwrap();
        assert!(spread <= page / 2 / 3, "{counts:?}");
        for sub in ["a", "b", "c"] {
            assert_eq!(received(&replies, sub), (newest_first(1..=2000), true));
        }
    }

    #[test]
    fn large_events_are_shared_by_bytes() {
        let mut relay = Relay::new();
        let content = "x".repeat(32 * 1024);
        for sequence in 1..=100 {
            let mut row = event(sequence, 1);
            row.content.clone_from(&content);
            relay.admit(row).unwrap();
        }
        let reader = relay.connect().unwrap();
        for sub in ["a", "b", "c"] {
            relay.handle(
                reader,
                ClientMessage::req(SubscriptionId::new(sub).unwrap(), vec![Filter::default()]),
            );
        }
        let live_only = Filter {
            limit: Some(0),
            ..Filter::default()
        };
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("z").unwrap(), vec![live_only]),
        );
        let replies = drain(&mut relay, reader);
        let position = |reply: (&str, Option<i64>)| {
            replies
                .iter()
                .position(|(s, at)| (s.as_str(), *at) == reply)
                .unwrap()
        };
        // Bytes, not messages, bound this queue. "a" filled it, and the live-only
        // request still got its EOSE without waiting for that replay to drain.
        let page = (MAX_REPLY_BYTES - LIVE_RESERVE_BYTES) / content.len();
        assert!(position(("z", None)) <= page, "{}", position(("z", None)));
        // While all three replay, each refill gives them equal bytes.
        let start = position(("c", Some(100)));
        let end = ["a", "b", "c"].map(|sub| position((sub, None)));
        let shared = &replies[start..*end.iter().min().unwrap()];
        let counts = ["a", "b", "c"].map(|sub| shared.iter().filter(|(s, _)| s == sub).count());
        let spread = counts.iter().max().unwrap() - counts.iter().min().unwrap();
        assert!(spread <= page / 2 / 3 + 1, "{counts:?}");
        for sub in ["a", "b", "c"] {
            assert_eq!(received(&replies, sub), (newest_first(1..=100), true));
        }
    }

    #[test]
    fn events_admitted_during_replay_go_out_live_exactly_once() {
        let mut relay = Relay::new();
        // Every 30th event is kind 1, the rest kind 2.
        let kind = |n: usize| if n.is_multiple_of(30) { 1 } else { 2 };
        // 500 events: "all" replays the whole history within its cap, and
        // "spent" replays 494, more than a page.
        for sequence in 1..=MAX_FILTER_LIMIT {
            relay.admit(event(sequence, kind(sequence))).unwrap();
        }
        let reader = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        // The first page spends the kind 1 limit of "spent" while its kind 2
        // filter, and all of "all", remain to replay.
        let spent = vec![kinds(&[1], Some(10)), kinds(&[2], None)];
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("spent").unwrap(), spent),
        );
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("all").unwrap(), vec![Filter::default()]),
        );
        assert!(relay.next(reader).unwrap().is_some());
        // A backdated event lands in the part neither walk has reached, beside
        // a current one and an ephemeral one.
        for live in [event(0, 1), event(1000, 1), event(1001, 20001)] {
            relay.handle(writer, ClientMessage::Event(live));
        }
        let mut replies = vec![(String::from("spent"), Some(500))];
        replies.extend(drain(&mut relay, reader));

        let (all, complete) = received(&replies, "all");
        assert!(complete);
        let mut history: Vec<_> = all
            .iter()
            .copied()
            .filter(|&n| (1..=500).contains(&n))
            .collect();
        assert_eq!(history, newest_first(1..=500));
        for live in [0, 1000, 1001] {
            assert_eq!(all.iter().filter(|&&n| n == live).count(), 1, "{live}");
        }
        assert_eq!(all.len(), 503);

        let (spent, complete) = received(&replies, "spent");
        assert!(complete);
        history = spent
            .iter()
            .copied()
            .filter(|&n| (1..=500).contains(&n))
            .collect();
        let kind_one = (1..=500usize).rev().filter(|&n| kind(n) == 1).take(10);
        let mut expected: Vec<_> = kind_one
            .chain((1..=500).filter(|&n| kind(n) == 2))
            .collect();
        expected.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(
            history,
            expected.iter().map(|&n| n as i64).collect::<Vec<_>>()
        );
        for live in [0, 1000] {
            assert_eq!(spent.iter().filter(|&&n| n == live).count(), 1, "{live}");
        }
        assert_eq!(spent.len(), expected.len() + 2);
        assert!(expected.len() > REPLAY_REPLIES);
    }

    #[test]
    fn close_during_replay_stops_it_and_frees_its_state() {
        let mut relay = Relay::new();
        admit_spread(&mut relay, 1000, 2);
        let reader = relay.connect().unwrap();
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("s").unwrap(), spread(2)),
        );
        assert!(relay.next(reader).unwrap().is_some());
        relay.handle(
            reader,
            ClientMessage::close(SubscriptionId::new("s").unwrap()),
        );
        assert!(relay.next(reader).unwrap().is_none());
        let session = &relay.sessions[&reader];
        assert!(session.subscriptions.is_empty());
        assert_eq!((session.queued_bytes, session.filter_bytes), (0, 0));
        assert_nothing_pinned(&relay);
        // Reusing the ID starts a fresh replay.
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("s").unwrap(), spread(2)),
        );
        let replies = drain(&mut relay, reader);
        assert_eq!(received(&replies, "s"), (newest_first(1..=1000), true));
    }

    #[test]
    fn replacement_during_replay_sends_each_version_at_most_once() {
        let mut relay = Relay::new();
        let replaceable = |sequence: usize, author: usize| {
            let mut row = event(sequence, 10002 + (author % 2) as u16);
            row.pubkey = id(author);
            row
        };
        for sequence in 1..=1000 {
            relay.admit(replaceable(sequence, sequence)).unwrap();
        }
        let reader = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        let filters = vec![kinds(&[10002], None), kinds(&[10003], None)];
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("s").unwrap(), filters),
        );
        // Replace one event already queued and one the walk has not reached.
        relay.handle(writer, ClientMessage::Event(replaceable(2000, 990)));
        relay.handle(writer, ClientMessage::Event(replaceable(2001, 5)));
        let replies = drain(&mut relay, reader);
        let (events, complete) = received(&replies, "s");
        assert!(complete);
        let mut expected: Vec<_> = newest_first(1..=1000)
            .into_iter()
            .filter(|&n| n != 5)
            .collect();
        expected.insert(MAX_REPLIES - LIVE_RESERVE_REPLIES, 2000);
        expected.insert(MAX_REPLIES - LIVE_RESERVE_REPLIES + 1, 2001);
        assert_eq!(events, expected);
        assert_nothing_pinned(&relay);
    }

    #[test]
    fn stats_count_accepted_and_rejected_events_but_not_duplicates() {
        let mut relay = Relay::new();
        let reader = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("s").unwrap(), vec![Filter::default()]),
        );
        relay.handle(writer, ClientMessage::Event(event(1, 1)));
        relay.handle(writer, ClientMessage::Event(event(1, 1)));
        relay.handle(writer, ClientMessage::Event(event(3, 0)));
        // An older profile of the same author is outranked by the stored one.
        relay.handle(writer, ClientMessage::Event(event(2, 0)));
        relay.reject(
            writer,
            RelayMessage::ok(event(4, 1).id, false, "invalid: bad signature"),
        );
        let stats = relay.stats();
        assert_eq!(stats.sessions, 2);
        assert_eq!(stats.subscriptions, 1);
        assert_eq!(stats.events, 2);
        assert_eq!(stats.accepted, 2);
        assert_eq!(stats.rejected, 2);
        let stored: usize = relay.store.ids.values().map(|e| e.row.charge).sum();
        assert_eq!(stats.event_bytes, stored);
    }

    #[test]
    fn rejecting_replacement_cancels_pending_and_live_delivery() {
        let mut relay = Relay::new();
        let reader = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        relay.admit(event(1, 1)).unwrap();
        relay.handle(
            reader,
            ClientMessage::req(SubscriptionId::new("s").unwrap(), vec![Filter::default()]),
        );
        relay.reject(
            reader,
            RelayMessage::closed(
                SubscriptionId::new("s").unwrap(),
                "invalid: malformed filter",
            ),
        );
        relay.handle(writer, ClientMessage::Event(event(2, 1)));
        assert_eq!(
            relay.next(reader).unwrap().unwrap().to_json(),
            r#"["CLOSED","s","invalid: malformed filter"]"#
        );
        assert!(relay.next(reader).unwrap().is_none());
        assert_eq!(relay.sessions[&reader].queued_bytes, 0);
        assert_eq!(relay.sessions[&reader].filter_bytes, 0);
    }

    #[test]
    fn memory_pressure_releases_backlogs_and_preserves_idle_subscriptions() {
        let mut relay = Relay::new();
        let reader = relay.connect().unwrap();
        relay.handle(
            reader,
            ClientMessage::req(
                SubscriptionId::new("live").unwrap(),
                vec![Filter::default()],
            ),
        );
        assert!(matches!(
            relay.next(reader).unwrap().unwrap(),
            RelayMessage::Eose { .. }
        ));
        let session = relay.sessions.get_mut(&reader).unwrap();
        assert!(session.queue.capacity() > 0);
        assert!(session.next(&relay.store, true).unwrap().is_none());
        assert_eq!(session.queue.capacity(), 0);
        assert!(session.subscriptions.contains_key("live"));

        let writer = relay.connect().unwrap();
        relay.handle(writer, ClientMessage::Event(event(1, 20001)));
        let session = relay.sessions.get_mut(&reader).unwrap();
        assert!(matches!(
            session.next(&relay.store, true),
            Err(DeliveryError::Overloaded)
        ));
        assert!(session.subscriptions.is_empty() && session.queue.is_empty());
        assert_eq!(relay.budget.as_ref().unwrap().load(Relaxed), 0);
        assert!(matches!(
            relay.next(writer).unwrap().unwrap(),
            RelayMessage::Ok { accepted: true, .. }
        ));
    }

    #[test]
    fn slow_reader_releases_subscription_and_queues_without_affecting_other_sessions() {
        let mut relay = Relay::new();
        let slow = relay.connect().unwrap();
        let writer = relay.connect().unwrap();
        relay.handle(
            slow,
            ClientMessage::req(SubscriptionId::new("s").unwrap(), vec![Filter::default()]),
        );
        for n in 0..MAX_REPLIES {
            relay.handle(writer, ClientMessage::Event(event(n, 20001)));
            assert!(matches!(
                relay.next(writer).unwrap().unwrap(),
                RelayMessage::Ok { accepted: true, .. }
            ));
        }
        assert!(relay.next(slow).is_err());
        assert!(relay.sessions[&slow].subscriptions.is_empty());
        assert_eq!(relay.budget.as_ref().unwrap().load(Relaxed), 0);
        relay.disconnect(slow);
        assert!(relay.next(writer).unwrap().is_none());
    }
}
