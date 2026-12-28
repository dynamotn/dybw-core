//! The offline write queue: port of bwss `Op`, `push_op` and `merge_patches` (`src/backend/runner.rs`) and the
//! flush loop, without the sealed file (M4) and the registry and ACL ops (M4).

use super::write::{DeleteOutcome, SyncWriteError, create, delete, update};
use crate::api::{ApiError, Client};
use crate::ports::{Clock, Http, Random};
use crate::vault::scan::{
    MarkedItem, Noted, Scan, SkipReason, Uninspectable, ValueSource, duplicate_order, organization, scan_noting,
};
use crate::vault::write::{
    FieldSet, HistoryQuestion, NewItem, Patch, ValueChange, WriteError, WriteRecord, record_write,
};
use crate::vault::{Keys, Namespace, Organizations};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// One queued write. Secrets inside are `Zeroizing`, so they are wiped when the op is dropped.
#[derive(Clone, Serialize, Deserialize)]
pub enum Op {
    Create(NewItem),
    Patch(Patch),
    /// `cipher_id` is the cipher the delete was read from, when known; `organization_id` that copy's organization.
    Delete {
        id: String,
        base_revision: String,
        cipher_id: Option<String>,
        #[serde(default)]
        organization_id: Option<String>,
    },
}

/// What a flush did, by `{ns}:id`. An op ends in one list, except a patch whose value was dropped as changed
/// elsewhere: it is in `dropped` and, when its other changes went through, also in `done`. A delete that stripped
/// the item but could not trash it (`refused`) or whose reply could not be read (`dropped`) is not counted done,
/// which is stricter than bwss.
#[derive(Debug, Default)]
pub struct FlushReport {
    /// Sent and accepted, or nothing left to send (an empty patch, a delete of what is no longer the tool's).
    pub done: Vec<String>,
    /// Still queued, with why. Not sent because the server or network is unavailable, the session expired (401) or
    /// the clock is off, which stop the flush; or, deferring only the ops of that id, because the item keeps changing,
    /// its copy cannot be read now, or it changed owner since the op was read from it (`OwnerChanged`).
    pub kept: Vec<(String, String)>,
    /// Removed without being sent (or without finishing): `Gone`, `Unmarked`, `SourceChanged`, size and other
    /// write errors, and a delete whose reply could not be read (`Unreadable`: the item stays stripped).
    pub dropped: Vec<(String, WriteError)>,
    /// Removed after the server refused it for good, or after a delete stripped the item but could not trash it
    /// (retrying cannot trash it: it is no longer the tool's, so the delete is not kept). A transient cause
    /// of the latter also stops the flush. The user must hear about these.
    pub refused: Vec<(String, ApiError)>,
    /// Still queued: the write needs the user's answer first (ADR 0016). Only the ops of that id wait.
    pub questions: Vec<(String, HistoryQuestion)>,
    /// Still queued, without stopping the flush: the op's own cipher can never be read by this tool (too large, an
    /// organization blob). The later ops of the id wait behind it; the user must hear about these.
    pub stuck: Vec<(String, Uninspectable)>,
}

fn target(op: &Op) -> &str {
    match op {
        Op::Create(i) => &i.id,
        Op::Patch(p) => &p.id,
        Op::Delete { id, .. } => id,
    }
}

/// One patch with the changes of `first` and then `later`, for the same item. `server` is the cached server copy's
/// base: a later value change read from it (the first one could not be shown, for example because the value
/// changed elsewhere) replaces the first one; a later change read from the first one's result keeps the first
/// one's base, so the value check still compares against what the server holds.
fn merge_patches(first: &Patch, mut later: Patch, ns: &Namespace, server: Option<(ValueSource, [u8; 32])>) -> Patch {
    let attr = ns.field("attr:");
    let replaces_attributes = later.remove.contains(&attr);
    let touched = |name: &str| {
        (replaces_attributes && name.starts_with(&attr))
            || later.set.iter().any(|f| f.name == name)
            || later.remove.iter().any(|n| n == name)
    };
    // A field the later patch sets or removes starts over: its earlier lines would otherwise come back after it.
    let kept_lines: Vec<_> = first.append_lines.iter().filter(|a| !touched(&a.name)).cloned().collect();
    let mut remove: Vec<String> = first.remove.iter().filter(|n| !touched(n)).cloned().collect();
    let mut set: Vec<FieldSet> = first.set.iter().filter(|f| !touched(&f.name)).cloned().collect();
    remove.append(&mut later.remove);
    set.append(&mut later.set);
    let mut append_lines = kept_lines;
    for add in later.append_lines {
        match append_lines.iter_mut().find(|a| a.name == add.name) {
            Some(a) => {
                let new: Vec<_> = add.lines.into_iter().filter(|l| !a.lines.contains(l)).collect();
                a.lines.extend(new);
            }
            None => append_lines.push(add),
        }
    }
    let value = merged_value(&first.value, later.value, server);
    Patch {
        id: first.id.clone(),
        cipher_id: first.cipher_id.clone().or(later.cipher_id),
        // The owner the first change was read under: a later change cannot widen what it was checked against.
        organization_id: first.organization_id.clone(),
        base_revision: first.base_revision.clone(),
        set,
        remove,
        append_lines,
        value,
        // An answer belongs to the value it was given for: never carried onto a later one.
        answer: later.answer,
    }
}

fn merged_value(first: &ValueChange, later: ValueChange, server: Option<(ValueSource, [u8; 32])>) -> ValueChange {
    let ValueChange::Set { source: later_source, secret, base_mark: later_mark, owned: later_owned } = later else {
        return first.clone();
    };
    let (source, base_mark, owned) = match first {
        ValueChange::Set { source, base_mark, secret: first_secret, owned }
            if server != Some((later_source, later_mark)) =>
        {
            // A binary first change to a value the user owns adds `{ns}:password` (§5.2): the later change was read
            // from that field and must go there, never into the user's value.
            let added_field = matches!(source, ValueSource::LoginPassword | ValueSource::NoteBody)
                && std::str::from_utf8(first_secret).is_err();
            (*source, *base_mark, *owned || later_owned || added_field)
        }
        _ => (later_source, later_mark, later_owned),
    };
    ValueChange::Set { source, secret, base_mark, owned }
}

/// Queues `op`. A patch for an item whose last queued op is a patch merges into it: two queued patches of one
/// value could not both pass the value check, since the first changes what the second was read from. `server` is
/// the base of the cached server copy of the patched item. A delete of an item whose create is still queued
/// cancels the create and everything queued for the item since: it never reached the server.
pub fn enqueue(queue: &mut Vec<Op>, ns: &Namespace, op: Op, server: Option<(ValueSource, [u8; 32])>) {
    let id = target(&op).to_owned();
    match op {
        Op::Patch(later) => {
            let last = queue.iter().rposition(|o| target(o) == id);
            if let Some(Op::Patch(first)) = last.and_then(|i| queue.get_mut(i)) {
                *first = merge_patches(first, later, ns, server);
            } else {
                queue.push(Op::Patch(later));
            }
        }
        other => {
            let created = queue.iter().rposition(|o| matches!(o, Op::Create(i) if i.id == id));
            match created {
                Some(pos) if matches!(other, Op::Delete { .. }) => {
                    let mut n = 0;
                    queue.retain(|o| {
                        n += 1;
                        n <= pos || target(o) != id
                    });
                }
                _ => queue.push(other),
            }
        }
    }
}

/// How one op ended.
pub(super) enum Step {
    Done,
    Drop(WriteError),
    /// Only the value changed elsewhere: the other changes of the patch still go.
    DropValue,
    Refuse(ApiError),
    /// Kept, and the flush stops: the cause (network, login, clock) is every op's.
    Keep(String),
    /// Kept, with the later ops of its id; the flush goes on with the other ids: the cause is this target's.
    Defer(String),
    Ask(HistoryQuestion),
    /// Deferred like `Defer`, but the target can never be read.
    Stuck(Uninspectable),
}

/// Errors that pass with time or a new login (bwss `api_failure` treats 401 as transient): the op waits.
fn waits(e: &ApiError) -> bool {
    e.is_transient() || matches!(e, ApiError::NotLoggedIn | ApiError::Http { status: 401, .. })
}

pub(super) fn classify(e: SyncWriteError) -> Step {
    match e {
        // The device's clock is every op's: it stops the flush.
        SyncWriteError::Write(e @ WriteError::BadClock) => Step::Keep(e.to_string()),
        // May pass (a copy that cannot be read now, bwss `Wait`): the change must not be lost.
        SyncWriteError::Write(e @ (WriteError::Uninspectable(_) | WriteError::Unsupported | WriteError::Crypto(_))) => {
            Step::Defer(e.to_string())
        }
        SyncWriteError::Write(WriteError::SourceChanged) => Step::DropValue,
        // Nothing was written: the change waits for the user's answer, never dropped.
        SyncWriteError::Write(WriteError::Ask(q)) => Step::Ask(q),
        SyncWriteError::Write(e) => Step::Drop(e),
        SyncWriteError::Api(e) if waits(&e) => Step::Keep(e.to_string()),
        SyncWriteError::Api(e) => Step::Refuse(e),
        // Changed under the write (bwss `Wait`): the next flush re-reads the item and decides again.
        SyncWriteError::StillChanging | SyncWriteError::OwnerChanged => Step::Defer(e.to_string()),
        // A cipher without an id cannot be addressed, so for the queue it is gone.
        SyncWriteError::MissingId => Step::Drop(WriteError::Gone),
    }
}

/// Where an op's target is.
enum Lookup {
    Found(Value),
    /// Not found, but a live cipher that cannot be read now might be it (bwss `Held`).
    Held,
    /// The op's own cipher, which this tool can never read.
    Stuck(Uninspectable),
    Missing,
}

/// A cipher no flush will ever read: too large (ADR 0019), or an organization blob (ADR 0021).
fn never_readable(u: Uninspectable, cipher: &Value) -> bool {
    u == Uninspectable::TooLarge || (u == Uninspectable::NewerFormat && organization(cipher).is_some())
}

/// The copy of the item the op is for. The op's own cipher (`cipher_id`) is the target when it still carries the
/// marker, and the op is held, whatever its owner, when that cipher is present but cannot be used now (an organization
/// whose key failed this unlock, as the engine holds it). Only when it is gone or no longer carries the marker, or there is no
/// `cipher_id`, §7 picks among the live ciphers carrying it (bwss `locate`). With no `cipher_id` and no such cipher, any personal
/// cipher that cannot be read holds the op; every other case is a target that is gone. A `create` is held only by an
/// unusable cipher whose marker names its id: one whose marker could not be read names none.
///
/// A cipher that scans as unmarked leaves `ciphers`: it is no op's target, so the later ops of the flush need not
/// decrypt its field names again. A server reply is pushed as a new entry, so it is always scanned.
fn find(
    ciphers: &mut Vec<Value>,
    ns: &Namespace,
    keys: &Keys,
    id: &str,
    cipher_id: Option<&str>,
    create: bool,
) -> Lookup {
    let mut held = false;
    let mut hinted: Option<Box<MarkedItem>> = None;
    let mut hint_held = false;
    let mut stuck = None;
    let mut winner: Option<Box<MarkedItem>> = None;
    ciphers.retain(|c| {
        #[cfg(test)]
        SCANS.with(|n| n.set(n.get() + 1));
        let mut noted = Noted::default();
        match scan_noting(c, ns, keys, &Organizations::All, &mut noted) {
            Scan::Unmarked => return false,
            // The op's own cipher is the target, whatever §7 would pick: a forged clone cannot take it over.
            Scan::Marked(m) if m.id == id && cipher_id == Some(server_id(c)) => hinted = Some(m),
            // With duplicates the §7 winner is the item, as in the scan.
            Scan::Marked(m) if m.id == id => {
                if winner.as_ref().is_none_or(|w| duplicate_order(&m, w).is_lt()) {
                    winner = Some(m);
                }
            }
            Scan::Uninspectable(_) | Scan::Skipped(_) if create => held |= noted.id.as_deref() == Some(id),
            Scan::Uninspectable(u) if cipher_id == Some(server_id(c)) && never_readable(u, c) => stuck = Some(u),
            // The op's own cipher is there but cannot be used now: held, never moved to a copy.
            Scan::Uninspectable(_) | Scan::Skipped(_) if cipher_id == Some(server_id(c)) => hint_held = true,
            // Without a hint, an item stopped for `dybw:requires` is held like an unreadable one: its change waits,
            // never dropped as gone.
            Scan::Uninspectable(_) | Scan::Skipped(SkipReason::NewerFormat) if cipher_id.is_none() => {
                held |= organization(c).is_none();
            }
            _ => {}
        }
        true
    });
    if let Some(h) = hinted {
        return Lookup::Found(h.cipher);
    }
    if let Some(u) = stuck {
        return Lookup::Stuck(u);
    }
    if hint_held {
        return Lookup::Held;
    }
    match winner {
        Some(w) => Lookup::Found(w.cipher),
        None if held => Lookup::Held,
        None => Lookup::Missing,
    }
}

#[cfg(test)]
thread_local!(pub(super) static SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

fn server_id(cipher: &Value) -> &str {
    cipher.get("id").and_then(Value::as_str).unwrap_or_default()
}

const HELD: &str = "the item cannot be read now";

/// The item is no longer owned as when the op was read from it (moved into or out of an organization, or between
/// two). shortcut: the op is kept unsent until the owner decides the §9 confirmation policy for queued ops (M4).
fn moved(cipher: &Value, recorded: Option<&str>) -> bool {
    organization(cipher).map(|o| o.as_str().unwrap_or_default()) != recorded
}

#[expect(clippy::too_many_arguments, reason = "flush's inputs, passed through")]
async fn run<H: Http, C: Clock>(
    op: &Op,
    client: &mut Client<H, C>,
    ns: &Namespace,
    keys: &Keys,
    records: &mut BTreeMap<String, WriteRecord>,
    rng: &impl Random,
    now_ms: i64,
    ciphers: &mut Vec<Value>,
) -> Step {
    match op {
        Op::Create(item) => {
            // Never twice: a create whose reply was lost has left its item in the list (bwss `run_create`).
            match find(ciphers, ns, keys, &item.id, None, true) {
                Lookup::Found(_) => return Step::Done,
                // A cipher that cannot be read now might be the item: a create would duplicate it.
                Lookup::Held | Lookup::Stuck(_) => return Step::Defer(HELD.into()),
                Lookup::Missing => {}
            }
            match create(client, ns, keys, rng, item).await {
                Ok(reply) => {
                    ciphers.push(reply);
                    Step::Done
                }
                Err(e) => classify(e),
            }
        }
        Op::Patch(p) => {
            let cipher = match find(ciphers, ns, keys, &p.id, p.cipher_id.as_deref(), false) {
                Lookup::Found(c) => c,
                Lookup::Held => return Step::Defer(HELD.into()),
                Lookup::Stuck(u) => return Step::Stuck(u),
                Lookup::Missing => return Step::Drop(WriteError::Gone),
            };
            if moved(&cipher, p.organization_id.as_deref()) {
                return classify(SyncWriteError::OwnerChanged);
            }
            let target = server_id(&cipher);
            // A record belongs to the cipher it was written to, as the engine's base entry (one without is older).
            if records.get(&p.id).is_some_and(|r| r.cipher_id.as_deref().is_some_and(|c| c != target)) {
                records.remove(&p.id);
            }
            let record = records.get(&p.id).cloned().unwrap_or_default();
            match update(client, ns, keys, &record, rng, now_ms, &cipher, p).await {
                Ok(reply) => {
                    // The next op for this item reads the server's answer, not the snapshot.
                    if let Some((reply, wrote_login)) = reply {
                        ciphers.retain(|c| server_id(c) != target);
                        ciphers.push(reply);
                        if let Some(mark) = wrote_login {
                            let record = records.entry(p.id.clone()).or_default();
                            record.cipher_id = Some(target.to_owned());
                            record_write(record, mark);
                        }
                    }
                    Step::Done
                }
                Err(e) => classify(e),
            }
        }
        Op::Delete { id, cipher_id, organization_id, .. } => {
            let cipher = match find(ciphers, ns, keys, id, cipher_id.as_deref(), false) {
                Lookup::Found(c) => c,
                Lookup::Held => return Step::Defer(HELD.into()),
                Lookup::Stuck(u) => return Step::Stuck(u),
                Lookup::Missing => return Step::Done,
            };
            if moved(&cipher, organization_id.as_deref()) {
                return classify(SyncWriteError::OwnerChanged);
            }
            match delete(client, ns, keys, rng, &cipher, id).await {
                Ok(outcome) => {
                    ciphers.retain(|c| server_id(c) != server_id(&cipher));
                    match outcome {
                        DeleteOutcome::Trashed | DeleteOutcome::KeptForeign | DeleteOutcome::Nothing => Step::Done,
                        DeleteOutcome::Stripped { trash } => Step::Refuse(trash),
                        DeleteOutcome::Unreadable(e) => Step::Drop(e),
                    }
                }
                Err(e) => classify(e),
            }
        }
    }
}

/// Sends the queued ops in order against `sync` (the `/sync` reply the ops were made from; later ops see the
/// replies of earlier ones). A cause every op shares (the network, a transient server error, the login, the clock)
/// keeps the op and stops the flush. A cause of one target (a copy that cannot be read now or ever, an item that keeps
/// changing or changed owner, a history question of ADR 0016) keeps the op and the later ops of its id, in order, and
/// the flush goes on with the other ids. Everything else removes the op and goes on, and says so in the report.
/// `Gone` and `Unmarked` drop an op (the item left the tool); `SourceChanged` drops the value
/// and sends the patch's other changes (bwss). `records` holds this device's write records by
/// `{ns}:id`, updated by every write to a login password and reset when the item is another cipher than the one written.
/// The caller saves the queue and the records afterwards.
#[expect(clippy::too_many_arguments, reason = "the writer's inputs, each the caller's")]
pub async fn flush<H: Http, C: Clock>(
    queue: &mut Vec<Op>,
    client: &mut Client<H, C>,
    ns: &Namespace,
    keys: &Keys,
    records: &mut BTreeMap<String, WriteRecord>,
    rng: &impl Random,
    now_ms: i64,
    sync: &Value,
) -> FlushReport {
    flush_until(queue, client, ns, keys, records, rng, now_ms, sync, &mut |_, _| true).await
}

/// What [`flush_until`] calls after each op; `dyn`, so every caller shares one instance of the flush.
type AfterOp<'a> = dyn FnMut(&[Op], &BTreeMap<String, WriteRecord>) -> bool + 'a;

/// [`flush`], showing `after_op` the queue and the records after each op that left its turn (sent, removed or kept
/// for later), so the caller can save them at once; the flush stops when it returns `false` (a lock, for example),
/// and the ops not yet run stay queued without a report entry.
#[expect(clippy::too_many_arguments, reason = "the writer's inputs, each the caller's")]
pub async fn flush_until<H: Http, C: Clock>(
    queue: &mut Vec<Op>,
    client: &mut Client<H, C>,
    ns: &Namespace,
    keys: &Keys,
    records: &mut BTreeMap<String, WriteRecord>,
    rng: &impl Random,
    now_ms: i64,
    sync: &Value,
    after_op: &mut AfterOp<'_>,
) -> FlushReport {
    let mut report = FlushReport::default();
    let mut ciphers = sync.get("ciphers").and_then(Value::as_array).cloned().unwrap_or_default();
    // Ids with a deferred op, and the queue position of the op to run next.
    let mut deferred = BTreeSet::new();
    let mut at = 0;
    while let Some(op) = queue.get(at) {
        let id = target(op).to_owned();
        if deferred.contains(&id) {
            at += 1;
            continue;
        }
        // Only this id waits when it is deferred: its op and later ones stay queued, in order.
        let defer = match run(op, client, ns, keys, records, rng, now_ms, &mut ciphers).await {
            Step::Done => {
                report.done.push(id);
                false
            }
            Step::Drop(e) => {
                report.dropped.push((id, e));
                false
            }
            Step::DropValue => {
                report.dropped.push((id, WriteError::SourceChanged));
                match queue.get_mut(at) {
                    Some(Op::Patch(p)) if !(p.set.is_empty() && p.remove.is_empty() && p.append_lines.is_empty()) => {
                        p.value = ValueChange::Keep;
                        continue;
                    }
                    _ => false,
                }
            }
            Step::Refuse(e) => {
                let stop = waits(&e);
                report.refused.push((id, e));
                if stop {
                    queue.remove(at);
                    break;
                }
                false
            }
            Step::Keep(why) => {
                report.kept.push((id, why));
                break;
            }
            Step::Defer(why) => {
                report.kept.push((id.clone(), why));
                deferred.insert(id)
            }
            Step::Ask(q) => {
                report.questions.push((id.clone(), q));
                deferred.insert(id)
            }
            Step::Stuck(u) => {
                report.stuck.push((id.clone(), u));
                deferred.insert(id)
            }
        };
        if defer {
            at += 1;
        } else {
            queue.remove(at);
        }
        if !after_op(queue, records) {
            break;
        }
    }
    report
}
