// Copyright 2026 Manuel Reyes Bravo
// SPDX-License-Identifier: Apache-2.0

//! The seven verbs. They are the whole surface an agent has.
//!
//! They replace an MCP server's `tools/list` + `tools/call`, with one
//! difference that is the point of the extension: the agent never calls
//! anything that acts. It proposes; PostgreSQL verifies, runs and records.
//!
//! HOW DURABLE A RECORD IS (`agent_gate.attempt_durability`):
//!
//! * a KEPT CHANGE is committed with the durability the server is configured
//!   with, always. Its flush also carries the record of the proposal that led
//!   to it, which sits earlier in the WAL -- so no change exists on disk
//!   without its proposal and its execution next to it.
//! * an ATTEMPT -- a proposal, a dry run, a read, a refusal, an abort: nothing
//!   that changed data -- is committed asynchronously when the setting is
//!   `fast` (the default). A server crash inside the walwriter's window can
//!   lose it. With `durable` every record pays its own flush.
//! * `propose_and_commit` writes the proposal and its execution in ONE transaction,
//!   so both ride on one commit: with `durable` the act pays one flush, not two.
//! * never relaxed in a transaction that had written something before the
//!   first verb ran: those writes are not the gate's to relax.
//!
//! NO PHANTOM TRANSACTION IDS. pgrx's `SpiClient::update` asks PostgreSQL for
//! the current transaction id before running anything, which ASSIGNS one. A
//! transaction with an id writes a commit record, and a durable commit record
//! is an fsync. So the gate's reads go through read-only SPI, and whether the
//! transaction already wrote is asked in C without assigning anything. The
//! first version got both wrong: every `discover` and `acts` paid a flush, and
//! the question "did this transaction already write?" answered itself yes by
//! asking -- which is why attempts were never relaxed.

use crate::exec::{collect_rows, in_subxact, Rows};
use crate::hooks::VERBS;
use crate::state;
use crate::verify::{self, Kind};
use pgrx::datum::DatumWithOid;
use pgrx::prelude::*;
use pgrx::JsonB;
use serde_json::{json, Value};
use std::ffi::CStr;
use std::time::Instant;

/// Rows of a write kept in the record as before/after. Reads are never kept:
/// copying what an agent READ into an audit table would copy the data itself.
const SAMPLE_ROWS: usize = 50;

struct Identity {
    agent: String,
    is_agent: bool,
    role: String,
}

fn identity() -> Identity {
    let role = unsafe {
        let name = pg_sys::GetUserNameFromId(pg_sys::GetUserId(), false);
        CStr::from_ptr(name).to_string_lossy().into_owned()
    };
    match crate::current_agent() {
        Some(agent) => Identity {
            agent,
            is_agent: true,
            role,
        },
        None => Identity {
            agent: format!("role:{role}"),
            is_agent: false,
            role,
        },
    }
}

struct Config {
    max_rows: i64,
    allow_ddl: bool,
    bindings: Vec<String>,
    /// Relation OIDs this agent may write even though an amplifying object sits on them
    /// (agent_gate.allow_write). The propose check skips them; the backstop still counts them.
    allowed: Vec<u32>,
}

/// The gate's own SQL that WRITES the record. Read-write SPI: assigns a
/// transaction id, which a write needs anyway.
fn call_internal<T: FromDatum + IntoDatum>(query: &str, args: &[DatumWithOid]) -> Option<T> {
    let _gate = state::trusted();
    crate::exec::with_gate_search_path(|| {
        Spi::connect_mut(|client| {
            client
                .update(query, Some(1), args)
                .expect("pg_agent_gate: internal call failed")
                .first()
                .get::<T>(1)
                .expect("pg_agent_gate: internal call returned an unexpected type")
        })
    })
}

/// Whether this database's schema charges the budget at commit (0.4.5 and later). Between
/// installing this library and ALTER EXTENSION UPDATE the schema is older: then the budget is
/// what that schema counts (the kept executions since the verb's start), as before, and nothing
/// is charged at commit -- `_spend` does not exist there, and calling it would abort every
/// transaction in which an agent kept a write (tests/audit10.sh runs 0.4.4's schema).
fn budget_charged_at_commit() -> bool {
    read_internal::<bool>(
        "select to_regprocedure('agent_gate_internal._spend(text,bigint)') is not null",
        &[],
    )
    .unwrap_or(false)
}

/// At PRE_COMMIT (state.rs): charge each agent's budget with what this transaction kept, at the
/// time of the commit. The window counts from here.
pub(crate) fn charge_budgets() {
    let spent = state::take_spent();
    if spent.is_empty() {
        return;
    }
    // The statement that called the verbs is over: no snapshot is active at PRE_COMMIT, as when
    // PostgreSQL fires the deferred triggers, which push one the same way. An error in between
    // aborts the transaction, and the abort pops it.
    unsafe { pg_sys::PushActiveSnapshot(pg_sys::GetTransactionSnapshot()) };
    for (agent, rows) in spent {
        let charged: Option<i64> = call_internal(
            "select agent_gate_internal._spend($1, $2)",
            &[agent.into(), rows.into()],
        );
        if charged != Some(rows) {
            error!("pg_agent_gate: an agent's write budget could not be charged, so this transaction cannot commit");
        }
    }
    unsafe { pg_sys::PopActiveSnapshot() };
}

/// The gate's own SQL that only READS. Read-only SPI: no transaction id, so no
/// commit record and no flush. The record functions called this way are
/// VOLATILE plpgsql, and read with a fresh snapshot inside.
pub(crate) fn read_internal<T: FromDatum + IntoDatum>(
    query: &str,
    args: &[DatumWithOid],
) -> Option<T> {
    let _gate = state::trusted();
    crate::exec::with_gate_search_path(|| {
        Spi::connect(|client| {
            client
                .select(query, Some(1), args)
                .expect("pg_agent_gate: internal read failed")
                .first()
                .get::<T>(1)
                .expect("pg_agent_gate: internal read returned an unexpected type")
        })
    })
}

fn config(who: &Identity) -> Config {
    if !who.is_agent {
        // A human or a service using the gate on purpose: the same checks, the
        // conservative limits, and no DDL.
        return Config {
            max_rows: 1000,
            allow_ddl: false,
            bindings: Vec::new(),
            allowed: Vec::new(),
        };
    }
    let found: Option<JsonB> = read_internal(
        "select agent_gate_internal._agent($1)",
        &[who.agent.clone().into()],
    );
    let Some(JsonB(agent)) = found.filter(|j| !j.0.is_null()) else {
        error!(
            "pg_agent_gate: this role is marked as agent \"{}\", but no agent by that name is registered",
            who.agent
        );
    };
    Config {
        max_rows: agent["max_rows"].as_i64().unwrap_or(0),
        allow_ddl: agent["allow_ddl"].as_bool().unwrap_or(false),
        bindings: agent["bindings"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|b| b.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        allowed: agent["allowed_writes"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_u64().map(|n| n as u32))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn not_from_inside() {
    if state::proposal_running() || state::checking() {
        error!("pg_agent_gate: a proposal cannot call the gate from inside itself");
    }
    // Every verb starts on the context the agent session started with (context.rs).
    crate::context::require(false);
}

/// Every verb that records starts here: no calls from inside a proposal, and
/// the first verb of a transaction notes whether something was already
/// written -- asked in C, because asking through read-write SPI assigns the
/// very transaction id the question is about.
fn begin_verb() {
    not_from_inside();
    // Only under READ COMMITTED. Under REPEATABLE READ or SERIALIZABLE every statement of the
    // transaction reads from the snapshot of its first one: the gate's check that a proposal was
    // not committed already, and the agent's own configuration (max_rows, allow_ddl, bindings),
    // would be read as they were when the agent began -- not as other sessions have since left
    // them. Sessions that opened REPEATABLE READ before any commit could each commit the same
    // proposal, and a max_rows the DBA lowered would not reach an open transaction
    // (tests/isolation.sh). An agent controls its connections and their isolation level, so the
    // gate refuses rather than trusting it.
    let level = unsafe { pg_sys::XactIsoLevel };
    if level != pg_sys::XACT_READ_COMMITTED as i32 {
        let name = match level as u32 {
            pg_sys::XACT_REPEATABLE_READ => "REPEATABLE READ",
            pg_sys::XACT_SERIALIZABLE => "SERIALIZABLE",
            pg_sys::XACT_READ_UNCOMMITTED => "READ UNCOMMITTED",
            _ => "another isolation level",
        };
        error!(
            "pg_agent_gate: the verbs run only under READ COMMITTED, and this transaction is {name}: \
             under it the gate would read its own record and this agent's configuration from a \
             snapshot older than other sessions' commits"
        );
    }
    // Not in a read-only transaction. Every verb writes its proposal and its outcome to the
    // record before anything else, so in a transaction opened READ ONLY -- pgjdbc's
    // setReadOnly(true), Spring's @Transactional(readOnly = true), a hot standby -- even a read
    // would fail on the gate's own INSERT, with PostgreSQL's error about a table the agent never
    // named. The gate says so itself: a proposal that cannot be recorded is not made.
    if unsafe { pg_sys::XactReadOnly } {
        error!(
            "pg_agent_gate: the verbs do not run in a read-only transaction: every proposal, a read \
             too, is written to the gate's record before it runs. Call the verb outside READ ONLY \
             (with pgjdbc, setReadOnly(false)); a hot standby cannot hold the record"
        );
    }
    if !state::txn_seen() {
        let already_wrote =
            unsafe { pg_sys::GetTopTransactionIdIfAny() } != pg_sys::TransactionId::INVALID;
        state::mark_txn_seen(already_wrote);
    }
}

/// The record of something that changed nothing may ride on an asynchronous
/// commit -- if the setting allows it and nothing in this transaction needs more.
fn relax_for_an_attempt() {
    debug1!(
        "pg_agent_gate: relax? fast={} seen={} foreign_writes={} kept_change={}",
        crate::attempts_fast(),
        state::txn_seen(),
        state::txn_foreign_writes(),
        state::txn_kept_change()
    );
    if crate::attempts_fast() && !state::txn_foreign_writes() && !state::txn_kept_change() {
        let _gate = state::trusted();
        Spi::run("SET LOCAL synchronous_commit = off")
            .expect("pg_agent_gate: could not relax the record of an attempt");
    }
}

/// A kept change gets the durability the server is configured with, whatever an
/// earlier verb of the same transaction relaxed or the session set.
fn restore_for_a_change() {
    state::mark_kept_change();
    let _gate = state::trusted();
    Spi::run("SET LOCAL synchronous_commit TO DEFAULT")
        .expect("pg_agent_gate: could not restore durability for a kept change");
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    DryRun,
    Commit,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::DryRun => "dry_run",
            Mode::Commit => "commit",
        }
    }
}

/// What this agent may touch, derived from the live catalog and the agent's
/// own privileges -- never from a list someone keeps by hand.
#[pg_extern]
pub fn discover(filter: default!(Option<&str>, "NULL"), max_objects: default!(i32, 50)) -> JsonB {
    not_from_inside();
    let who = identity();
    // The agent cannot read the allow-list table, so the gate passes the relations it allowed as a
    // parameter; discover marks every other amplifying table as write_refused, with the reason.
    let allowed: Vec<i64> = config(&who).allowed.iter().map(|o| *o as i64).collect();
    let found: Option<JsonB> = read_internal(
        crate::schema::DISCOVER_SQL,
        &[
            filter.map(str::to_string).into(),
            max_objects.into(),
            allowed.into(),
        ],
    );
    let mut out = found.map(|j| j.0).unwrap_or_else(|| json!({}));
    out["agent"] = json!(who.agent);
    JsonB(out)
}

/// Propose one statement. Nothing runs: it is verified and recorded.
#[pg_extern]
pub fn propose(
    sql: &str,
    intent: &str,
    params: default!(Option<Vec<Option<String>>>, "NULL"),
) -> JsonB {
    begin_verb();
    JsonB(propose_one(sql, intent, params))
}

/// Propose one statement and, if it verifies, commit it -- in ONE call, so in one
/// transaction: the proposal and its execution are written by the same commit, and with
/// `attempt_durability = durable` an act pays one flush instead of the two that
/// `propose` and `commit` pay (tests/flushes.sh counts them).
///
/// It is `propose` followed by `commit`, not a way around them: the statement is verified
/// here and AGAIN, against the database of that instant, by the same `execute` that
/// `commit` runs, so the refusals, the row limit, the backstop, the assertions and the
/// record are the ones `commit` has. What it gives up is the look in between -- there is
/// no `dry_run` before the change -- so it suits a statement whose effect the agent has
/// already seen, or a read.
///
/// One transaction cuts both ways. A statement cancelled, or an error the gate's own
/// subtransaction does not catch, leaves neither row in the record, where `propose` +
/// `commit` would have kept the proposal; the server log keeps the verdict either way.
/// That is the README's "the record is transactional", applied to a single call.
#[pg_extern]
pub fn propose_and_commit(
    sql: &str,
    intent: &str,
    params: default!(Option<Vec<Option<String>>>, "NULL"),
) -> JsonB {
    begin_verb();
    let mut proposal = propose_one(sql, intent, params);
    let commit = match (proposal["ok"].as_bool(), proposal["proposal"].as_i64()) {
        (Some(true), Some(id)) => {
            proposal["next"] = json!("committed in this same call: see commit");
            execute(id, Mode::Commit)
        }
        _ => Value::Null,
    };
    let outcome = if commit.is_null() {
        json!("refused_at_propose")
    } else {
        commit["outcome"].clone()
    };
    JsonB(json!({ "outcome": outcome, "proposal": proposal, "commit": commit }))
}

/// The body of `propose`, shared with `propose_and_commit`: verify, record, answer. The
/// caller has already run `begin_verb`.
fn propose_one(sql: &str, intent: &str, params: Option<Vec<Option<String>>>) -> Value {
    if intent.trim().chars().count() < 3 {
        error!("pg_agent_gate: say what the proposal is for (intent); it stays in the record");
    }
    // The record is append-only, so what goes into it is bounded: anything accepted here is
    // kept for good.
    let max_sql = crate::MAX_PROPOSAL_BYTES.get().max(0) as usize;
    let max_intent = crate::MAX_INTENT_BYTES.get().max(0) as usize;
    let params_len: usize = params.as_ref().map_or(0, |p| {
        p.iter().map(|x| x.as_ref().map_or(0, String::len)).sum()
    });
    if sql.len() + params_len > max_sql {
        error!(
            "pg_agent_gate: the proposal is {} bytes with its parameters, over agent_gate.max_proposal_bytes ({max_sql}); the record keeps every proposal",
            sql.len() + params_len
        );
    }
    if intent.len() > max_intent {
        error!(
            "pg_agent_gate: the intent is {} bytes, over agent_gate.max_intent_bytes ({max_intent}); say what it is for, briefly",
            intent.len()
        );
    }
    let who = identity();
    let cfg = config(&who);
    let verdict = verify::verify(sql, &params, cfg.allow_ddl, &cfg.allowed, true);
    let kind = verdict.kind.map(|k| k.as_str()).unwrap_or("unknown");

    relax_for_an_attempt();
    let id: i64 = call_internal(
        "select agent_gate_internal._record_proposal($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        &[
            who.agent.clone().into(),
            who.role.clone().into(),
            intent.to_string().into(),
            sql.to_string().into(),
            params.clone().into(),
            kind.to_string().into(),
            verdict.ok.into(),
            JsonB(verdict.checks_json()).into(),
            verdict.estimated_rows.into(),
        ],
    )
    .expect("pg_agent_gate: the proposal was not recorded");

    // Verification ran the agent's SQL (a DDL's trial, the planner's folding): the context is still
    // the session's, or the verb refuses and the record of it goes with it (context.rs).
    crate::context::require(false);
    log!(
        "pg_agent_gate: agent={} proposal={} kind={} ok={}",
        who.agent,
        id,
        kind,
        verdict.ok
    );
    state::written_to_record(format!(
        "proposal {id} of agent {} (role {}): kind={kind} ok={} intent={} sql={}",
        who.agent,
        who.role,
        verdict.ok,
        serde_json::to_string(intent).unwrap_or_default(),
        serde_json::to_string(sql).unwrap_or_default(),
    ));

    json!({
        "proposal": id,
        "ok": verdict.ok,
        "kind": verdict.kind.map(|k| k.as_str()),
        "checks": verdict.checks_json(),
        "estimated_rows": verdict.estimated_rows,
        "expires_in_seconds": crate::PROPOSAL_TTL_SECONDS.get(),
        "next": if verdict.ok {
            "agent_gate.dry_run(proposal) shows the exact effect; agent_gate.commit(proposal) makes it real"
        } else {
            "fix what failed and propose again"
        },
    })
}

/// Run the proposal and undo it: the exact effect, before/after of every row,
/// and whether bound assertions would still hold. Nothing is kept.
#[pg_extern]
pub fn dry_run(proposal: i64) -> JsonB {
    begin_verb();
    JsonB(execute(proposal, Mode::DryRun))
}

/// Run the proposal and keep it, if every guard still agrees.
#[pg_extern]
pub fn commit(proposal: i64) -> JsonB {
    begin_verb();
    JsonB(execute(proposal, Mode::Commit))
}

/// What this agent proposed and did, newest first.
#[pg_extern]
pub fn acts(max_acts: default!(i32, 20)) -> JsonB {
    not_from_inside();
    let who = identity();
    let found: Option<JsonB> = read_internal(
        "select agent_gate_internal._acts($1, $2)",
        &[who.agent.into(), max_acts.into()],
    );
    JsonB(found.map(|j| j.0).unwrap_or_else(|| json!([])))
}

/// Who this session is, and whether the gate is actually enforced in it.
#[pg_extern]
pub fn whoami() -> JsonB {
    let who = identity();
    JsonB(json!({
        "agent": who.agent,
        "is_agent": who.is_agent,
        "role": who.role,
        "enforced": crate::hooks::installed(),
        "loaded_at_server_start": crate::preloaded(),
        "attempt_durability": crate::attempt_durability_name(),
        "verbs": VERBS,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// The record functions ask this. True only for the gate's own SQL.
#[pg_extern]
fn _inside_gate() -> bool {
    state::internal_call_allowed()
}

/// The assertion runner asks this. True only while the gate checks assertions.
#[pg_extern]
fn _checking() -> bool {
    state::checking()
}

struct Outcome {
    rows: Rows,
    abort: Option<String>,
    assertions: Vec<Value>,
    /// The rows a write really changed -- the statement's own, or what the backstop measured
    /// when cascades, triggers or rules moved more. What the write budget is charged.
    moved: Option<i64>,
}

#[allow(clippy::too_many_arguments)]
fn record_execution(
    proposal: i64,
    mode: Mode,
    outcome: &str,
    reason: Option<String>,
    rows_affected: Option<i64>,
    rows_returned: Option<i32>,
    truncated: Option<bool>,
    assertions: Value,
    sample: Option<Value>,
    duration_ms: f64,
    rows_moved: Option<i64>,
) -> Option<i64> {
    if outcome == "kept" {
        restore_for_a_change();
    } else {
        relax_for_an_attempt();
    }
    let told = format!(
        "of proposal {proposal}: mode={} outcome={outcome} rows_affected={} reason={}",
        mode.as_str(),
        rows_affected
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into()),
        serde_json::to_string(&reason).unwrap_or_default(),
    );
    let id: Option<i64> = call_internal(
        "select agent_gate_internal._record_execution($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        &[
            proposal.into(),
            mode.as_str().to_string().into(),
            outcome.to_string().into(),
            reason.into(),
            rows_affected.into(),
            rows_returned.into(),
            truncated.into(),
            JsonB(assertions).into(),
            sample.map(JsonB).into(),
            duration_ms.into(),
            rows_moved.into(),
        ],
    );
    if let Some(e) = id {
        state::written_to_record(format!("execution {e} {told}"));
    }
    id
}

fn refuse_execution(
    who: &Identity,
    proposal: i64,
    mode: Mode,
    started: Instant,
    reason: String,
    checks: Value,
) -> Value {
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    let execution = record_execution(
        proposal,
        mode,
        "refused",
        Some(reason.clone()),
        None,
        None,
        None,
        json!([]),
        None,
        ms,
        None,
    );
    log!(
        "pg_agent_gate: agent={} proposal={} mode={} outcome=refused",
        who.agent,
        proposal,
        mode.as_str()
    );
    json!({
        "proposal": proposal,
        "mode": mode.as_str(),
        "outcome": "refused",
        "reason": reason,
        "checks": checks,
        "execution": execution,
        "duration_ms": ms,
    })
}

/// Tuple operations (insert + update + delete) this transaction has made to user tables outside
/// the gate's own schemas. Read before and after the statement inside the same subtransaction, the
/// difference is what the statement AND everything it fired -- triggers, cascades, rules, functions
/// -- changed, which `rows.processed` (the top-level count) misses. It counts tuples, so it
/// over-counts (the safe side), and does not see TRUNCATE (blocked as DDL). The gate's own
/// bookkeeping is excluded so its record does not inflate an agent's budget.
fn xact_tuples() -> Option<i64> {
    let _running = state::proposal();
    // None only on a real SPI failure: the coalesce guarantees a non-null value otherwise, so the
    // caller can tell "nothing changed" (Some(0)) from "could not measure" (None) and fail closed.
    //
    // The same sum pg_stat_xact_user_tables gives, without the view: it computes a dozen
    // statistics per relation and joins pg_namespace, twice per commit, and its cost grows with
    // the number of relations in the database. Same relations -- tables and materialized views
    // outside pg_catalog, information_schema and the TOAST schemas (TOAST tables are relkind
    // 't', so they are left out by kind) -- and the gate's own schemas excluded.
    crate::exec::get_one_prepared::<i64>(
        "select coalesce(sum(pg_catalog.pg_stat_get_xact_tuples_inserted(c.oid) \
                           + pg_catalog.pg_stat_get_xact_tuples_updated(c.oid) \
                           + pg_catalog.pg_stat_get_xact_tuples_deleted(c.oid)), 0)::bigint \
           from pg_catalog.pg_class c \
          where c.relkind in ('r', 'm', 'p') \
            and c.relnamespace not in (select n.oid from pg_catalog.pg_namespace n \
                                        where n.nspname in ('pg_catalog', 'information_schema', \
                                                            'agent_gate', 'agent_gate_internal'))",
        &[],
        &[],
    )
    .ok()
    .flatten()
}

/// A row moved to another partition is one row. An UPDATE that changes a partition key deletes
/// the row from one partition and inserts it into another, and the tuple counters record exactly
/// that: a delete and an insert, and no update. Counted as they come, each moved row would count
/// twice, and an UPDATE of a partition key over half of max_rows would be refused, the refusal
/// blaming a trigger, cascade, rule or function the table does not have.
///
/// How many rows the statement moved is not counted anywhere, so it is bounded from what is: each
/// row the UPDATE named (`processed`) was either updated in place -- one update in the counters --
/// or moved; so it moved at most `processed - updates`, the updates of every table in the
/// transaction since the statement started (more updates, from a trigger, only lower the bound).
/// A move is also a delete and an insert in the leaves of the target's partition tree, so at most
/// as many as those. The smallest of the three is subtracted: never more than the rows that really
/// moved, so whatever else changed is still counted. Only when every leaf is a heap table: an update
/// of a foreign partition is not in the counters, and the bound would not hold. Anything that cannot
/// be read subtracts nothing (the safe side).
struct Relocation {
    updated: i64,
    inserted: i64,
    deleted: i64,
}

fn relocation(root: pg_sys::Oid) -> Option<Relocation> {
    let _running = state::proposal();
    let found = crate::exec::get_one_prepared::<JsonB>(
        "select pg_catalog.jsonb_build_object( \
            'updated', (select coalesce(sum(pg_catalog.pg_stat_get_xact_tuples_updated(c.oid)), 0) \
                          from pg_catalog.pg_class c \
                         where c.relkind in ('r', 'm', 'p') \
                           and c.relnamespace not in (select n.oid from pg_catalog.pg_namespace n \
                                where n.nspname in ('pg_catalog', 'information_schema', \
                                                    'agent_gate', 'agent_gate_internal'))), \
            'inserted', (select coalesce(sum(pg_catalog.pg_stat_get_xact_tuples_inserted(t.relid)), 0) \
                           from pg_catalog.pg_partition_tree($1) t where t.isleaf), \
            'deleted', (select coalesce(sum(pg_catalog.pg_stat_get_xact_tuples_deleted(t.relid)), 0) \
                          from pg_catalog.pg_partition_tree($1) t where t.isleaf), \
            'heap_leaves', (select pg_catalog.bool_and(c.relkind = 'r' and a.amname = 'heap') \
                              from pg_catalog.pg_partition_tree($1) t \
                              join pg_catalog.pg_class c on c.oid = t.relid \
                              left join pg_catalog.pg_am a on a.oid = c.relam \
                             where t.isleaf))",
        &[PgOid::BuiltIn(PgBuiltInOids::OIDOID)],
        &[root.into()],
    )
    .ok()
    .flatten()?;
    let j = found.0;
    if j["heap_leaves"].as_bool() != Some(true) {
        return None;
    }
    Some(Relocation {
        updated: j["updated"].as_i64()?,
        inserted: j["inserted"].as_i64()?,
        deleted: j["deleted"].as_i64()?,
    })
}

/// The rows the statement can only have moved between partitions (see Relocation), 0 or more.
fn relocated_rows(before: &Relocation, after: &Relocation, processed: i64) -> i64 {
    let updated = after.updated.saturating_sub(before.updated);
    let inserted = after.inserted.saturating_sub(before.inserted);
    let deleted = after.deleted.saturating_sub(before.deleted);
    processed
        .saturating_sub(updated)
        .min(inserted)
        .min(deleted)
        .max(0)
}

/// The same backstop for a DDL, per relation. A schema change runs code over rows -- a
/// DEFAULT or a CHECK added to a table that has some, an index expression, a range type's
/// support function in an index build -- and what that code changes must be counted too:
/// otherwise an allow_ddl agent's ALTER TABLE ... DEFAULT over a DBA's volatile function could
/// delete rows of another table and be recorded as a ddl of 0 rows. Rows of the
/// relations the DDL itself creates are its own (a CREATE TABLE AS fills one, a table rewrite
/// writes a new heap), so the count is taken over the relations that existed before it: their
/// counters, keyed by OID, before the statement; their sum since, after it.
fn xact_tuples_by_relation() -> Option<JsonB> {
    let _running = state::proposal();
    crate::exec::get_one_prepared::<JsonB>(
        "select coalesce(pg_catalog.jsonb_object_agg(c.oid::text, \
                           pg_catalog.pg_stat_get_xact_tuples_inserted(c.oid) \
                         + pg_catalog.pg_stat_get_xact_tuples_updated(c.oid) \
                         + pg_catalog.pg_stat_get_xact_tuples_deleted(c.oid)), '{}'::jsonb) \
           from pg_catalog.pg_class c \
          where c.relkind in ('r', 'm', 'p') \
            and c.relnamespace not in (select n.oid from pg_catalog.pg_namespace n \
                                        where n.nspname in ('pg_catalog', 'information_schema', \
                                                            'agent_gate', 'agent_gate_internal'))",
        &[],
        &[],
    )
    .ok()
    .flatten()
}

fn xact_tuples_since(before: &JsonB) -> Option<i64> {
    let _running = state::proposal();
    crate::exec::get_one_prepared::<i64>(
        "select coalesce(sum(pg_catalog.pg_stat_get_xact_tuples_inserted(c.oid) \
                           + pg_catalog.pg_stat_get_xact_tuples_updated(c.oid) \
                           + pg_catalog.pg_stat_get_xact_tuples_deleted(c.oid) \
                           - b.value::bigint), 0)::bigint \
           from pg_catalog.pg_class c \
           join pg_catalog.jsonb_each_text($1) b on b.key = c.oid::text",
        &[PgOid::BuiltIn(PgBuiltInOids::JSONBOID)],
        &[JsonB(before.0.clone()).into()],
    )
    .ok()
    .flatten()
}

fn execute(proposal: i64, mode: Mode) -> Value {
    let started = Instant::now();
    let who = identity();

    // A commit LOCKS the proposal's row while it decides; a dry run does not.
    // Without the lock two concurrent commits of the same proposal each read
    // 'committed' from their own snapshot, where the other had not committed
    // yet, and both ran it -- measured, the change was applied twice
    // (tests/hostile.sh). The locking path goes through read-write SPI because
    // a row lock needs a transaction id, which a commit is about to spend
    // anyway; reads keep using read-only SPI so they still spend none.
    //
    // Ownership first, without a lock. With the lock first, another agent could hold a
    // proposal's row lock from an open transaction and block its owner, and each refused attempt
    // would be recorded as an execution of the owner's proposal -- rows in someone else's record,
    // naming the owner. A proposal that does not exist and one that belongs to another agent get
    // the same answer, and only the server log tells them apart.
    let peek: Option<JsonB> = read_internal::<JsonB>(
        "select agent_gate_internal._load_proposal($1)",
        &[proposal.into()],
    )
    .filter(|j| !j.0.is_null());
    let owner = peek
        .as_ref()
        .and_then(|j| j.0["agent"].as_str().map(str::to_string));
    // A proposal made under an earlier registration of this name belongs to that registration, not
    // to this one: the same answer as another agent's.
    let earlier = peek.as_ref().and_then(|j| j.0["predates_agent"].as_bool()) == Some(true);
    if owner.as_deref() != Some(who.agent.as_str()) || earlier {
        log!(
            "pg_agent_gate: agent={} asked for proposal {} which {}",
            who.agent,
            proposal,
            if earlier {
                "was made under an earlier registration of this name"
            } else if owner.is_some() {
                "belongs to another agent"
            } else {
                "does not exist"
            }
        );
        return json!({ "proposal": proposal, "mode": mode.as_str(), "outcome": "refused", "reason": "this agent has no proposal with that id" });
    }
    let loaded: Option<JsonB> = if mode == Mode::Commit {
        call_internal(
            "select agent_gate_internal._load_proposal($1, true)",
            &[proposal.into()],
        )
    } else {
        peek
    };
    let Some(JsonB(p)) = loaded.filter(|j| !j.0.is_null()) else {
        log!(
            "pg_agent_gate: agent={} asked for proposal {} which does not exist",
            who.agent,
            proposal
        );
        return json!({ "proposal": proposal, "mode": mode.as_str(), "outcome": "refused", "reason": "this agent has no proposal with that id" });
    };

    if p["agent"].as_str() != Some(who.agent.as_str()) {
        let owner = p["agent"].as_str().unwrap_or("?").to_string();
        return refuse_execution(
            &who,
            proposal,
            mode,
            started,
            format!("the proposal belongs to {owner}"),
            json!(null),
        );
    }
    if p["ok"].as_bool() != Some(true) {
        return refuse_execution(
            &who,
            proposal,
            mode,
            started,
            "the proposal did not pass verification".into(),
            json!(null),
        );
    }
    let ttl = f64::from(crate::PROPOSAL_TTL_SECONDS.get());
    if p["age_seconds"].as_f64().unwrap_or(f64::MAX) > ttl {
        return refuse_execution(
            &who,
            proposal,
            mode,
            started,
            format!("the verification is older than {ttl} seconds: a verification is about the database at a moment, propose again"),
            json!(null),
        );
    }
    if mode == Mode::Commit && p["committed"].as_bool() == Some(true) {
        return refuse_execution(
            &who,
            proposal,
            mode,
            started,
            "it was already committed once".into(),
            json!(null),
        );
    }
    // A requires_approval agent commits only what an approver has approved. The
    // approval only lifts this block: the guards below still run. _load_proposal
    // reports the agent's flag and whether an approval exists.
    if mode == Mode::Commit
        && p["requires_approval"].as_bool() == Some(true)
        && p["approved"].as_bool() != Some(true)
    {
        return refuse_execution(
            &who,
            proposal,
            mode,
            started,
            "this agent requires approval: an approver must call agent_gate.approve(proposal) \
             before this can be committed"
                .into(),
            json!(null),
        );
    }
    // What dry_run showed must be what commit keeps. DateStyle, standard_conforming_strings and
    // the rest decide how the statement reads its literals and writes its values, and the session
    // may change them between the two calls.
    if let Some(changed) = p["settings_changed"].as_str() {
        return refuse_execution(
            &who,
            proposal,
            mode,
            started,
            format!("session settings changed since it was verified: {changed}; set them back, or propose again"),
            json!(null),
        );
    }

    let sql = p["sql"].as_str().unwrap_or_default().to_string();
    let params: Option<Vec<Option<String>>> = p["params"]
        .as_array()
        .map(|a| a.iter().map(|x| x.as_str().map(str::to_string)).collect());

    // The world may have changed since the proposal. Verify again, now.
    let cfg = config(&who);
    let verdict = verify::verify(&sql, &params, cfg.allow_ddl, &cfg.allowed, false);
    if !verdict.ok {
        let why = verdict
            .first_failure()
            .map(|c| c.detail.clone())
            .unwrap_or_default();
        return refuse_execution(
            &who,
            proposal,
            mode,
            started,
            format!("it no longer verifies: {why}"),
            verdict.checks_json(),
        );
    }
    let kind = verdict.kind.expect("a passing verdict has a kind");
    let cap = crate::MAX_RESULT_ROWS.get().max(0) as usize;
    let statement = if verdict.append_returning {
        // On its own line: a trailing -- comment must not swallow it.
        format!(
            "{}\nRETURNING to_jsonb(old) AS before, to_jsonb(new) AS after",
            verdict.statement
        )
    } else {
        verdict.statement.clone()
    };
    let args = verify::text_args(&params);
    let bindings = cfg.bindings.clone();
    let max_rows = cfg.max_rows;
    let (judge_alters, judge_redefinitions) = (verdict.judge_alters, verdict.judge_redefinitions);
    let partitioned_update = if kind == Kind::Write {
        verdict.partitioned_update
    } else {
        None
    };

    // The write budget. max_rows bounds one proposal, but an agent that loops can split a write it
    // was refused into slices that each fit (a 6-row table emptied in two legal commits, 5 + 1). So
    // an agent's writes are also counted against a budget per window, from the record of what it
    // already kept. Read HERE, before the subtransaction: on commit the agent's row is locked, and
    // a lock taken inside the subtransaction would be released when a guard aborts it. dry_run
    // reads without the lock and reports the same verdict. Only agents have a budget; a human using
    // the gate on purpose has none.
    // Ok(Some((budget, used))), Ok(None) = no budget applies, Err(()) = it could not be read.
    // A DDL counts against it too: what it changes in tables that existed before it.
    let budget: Result<Option<(i64, i64)>, ()> = if kind != Kind::Read && who.is_agent {
        let q = "select agent_gate_internal._budget($1, $2)";
        let found: Option<JsonB> = if mode == Mode::Commit {
            call_internal(q, &[who.agent.clone().into(), true.into()])
        } else {
            read_internal(q, &[who.agent.clone().into(), false.into()])
        };
        found
            .and_then(|JsonB(b)| {
                // What the record holds, plus what this transaction kept and charges at commit.
                Some((
                    b["budget"].as_i64()?,
                    b["used"].as_i64()?
                        + if budget_charged_at_commit() {
                            state::spent_unrecorded(&who.agent)
                        } else {
                            0
                        },
                ))
            })
            .map(Some)
            .ok_or(())
    } else {
        Ok(None)
    };

    let result = in_subxact(
        || {
            // Whatever runs from here is judged by the floor as this kind of statement.
            let _kind = state::kind_scope();
            state::set_running_kind(verify::running(kind));
            let tup_before = xact_tuples(); // the backstop's starting point, inside this subxact
            let relocation_before = partitioned_update.and_then(relocation);
            let ddl_before = if kind == Kind::Ddl {
                xact_tuples_by_relation()
            } else {
                None
            };
            // Hold the executing window across BOTH the verified statement and the gate's own SET
            // CONSTRAINTS below (where deferred constraint triggers fire): any utility a trigger,
            // constraint or function reaches is nested and refused, except the one the gate runs
            // on purpose, which it exempts with allow_gate_utility(). It is dropped before the
            // bound-assertion phase, which runs the gate's own pg_living_assertions code (and may
            // itself use utility) and is not the agent's statement.
            let exec_guard = state::executing_verified();
            let rows = {
                let _running = state::proposal();
                Spi::connect_mut(|client| {
                    // The verified statement is itself a utility only when it is DDL (an allow_ddl
                    // agent's CREATE INDEX, ...): exempt that one, so it is not refused as nested.
                    if kind == Kind::Ddl {
                        crate::reach::begin(judge_alters, judge_redefinitions);
                        state::allow_gate_utility();
                    }
                    match kind {
                        // NOT `select`: read-only SPI runs on the snapshot of the
                        // statement that called the verb, and would not see what
                        // earlier statements of the same transaction wrote. A read
                        // cannot keep anything anyway: its subtransaction is
                        // always rolled back.
                        Kind::Read => {
                            client
                                .update(statement.as_str(), Some((cap + 1) as _), &args)
                                .expect("the read failed");
                        }
                        // A write goes through SPI directly: a MERGE that returns rows -- the gate
                        // adds RETURNING to show before and after -- answers SPI_OK_MERGE_RETURNING
                        // (19, PostgreSQL 17), which pgrx 0.19 does not know and rejects as an
                        // unrecognized SPI status code.
                        Kind::Write => unsafe { crate::exec::spi_write(statement.as_str(), &args) },
                        Kind::Ddl => {
                            client
                                .update(statement.as_str(), None, &args)
                                .expect("the statement failed");
                        }
                    }
                    unsafe { collect_rows(cap) }
                })
            };
            // What the DDL dropped was judged as it went (reach.rs); what it altered and created, now.
            if kind == Kind::Ddl {
                let _running = state::proposal();
                crate::reach::judge_or_refuse();
            }

            let mut abort = None;
            let mut moved_total: Option<i64> = None;
            if kind != Kind::Read {
                // Deferred constraints fire HERE, inside the gate, and not at the
                // caller's commit where nothing would be watching.
                {
                    let _running = state::proposal();
                    state::allow_gate_utility(); // SET CONSTRAINTS is the gate's own utility
                    Spi::run("SET CONSTRAINTS ALL IMMEDIATE").expect("constraints");
                }
                if kind == Kind::Write {
                    moved_total = Some(rows.processed as i64);
                }
                if kind == Kind::Ddl {
                    match ddl_before.as_ref().and_then(xact_tuples_since) {
                        Some(moved) => {
                            moved_total = Some(moved);
                            if moved > max_rows {
                                abort = Some(format!(
                                    "it changed {moved} rows of tables that existed before it -- from a default, \
                                     a constraint, an index expression or a function it ran -- more than this \
                                     agent may change in one statement"
                                ));
                            }
                        }
                        None => {
                            abort = Some(
                                "the row-count backstop could not read the transaction's tuple statistics, \
                                 so this DDL cannot be proven to change no more rows than this agent may"
                                    .into(),
                            );
                        }
                    }
                }
                if kind == Kind::Write && rows.processed as i64 > max_rows {
                    // No number in the refusal: "may touch at most N" tells a looping model the
                    // size of the slice to cut. The agent can still ask discover() for its limit.
                    abort = Some(format!(
                        "it touched {} rows, more than this agent may change in one statement",
                        rows.processed
                    ));
                } else if kind == Kind::Write {
                    // Backstop: the top-level count is not the whole story. Measure the tuples this
                    // transaction changed over the statement (triggers, cascades, rules, functions
                    // included) and abort if they exceed the limit -- the count check that catches an
                    // amplifier the propose checks did not, and what makes an allow-list safe. Fail
                    // CLOSED: if a snapshot could not be read, abort rather than assume zero.
                    match (tup_before, xact_tuples()) {
                        (Some(before), Some(after)) => {
                            let relocated = match (&relocation_before, partitioned_update) {
                                (Some(b), Some(root)) => relocation(root)
                                    .map_or(0, |a| relocated_rows(b, &a, rows.processed as i64)),
                                _ => 0,
                            };
                            let moved = after.saturating_sub(before).saturating_sub(relocated);
                            moved_total = Some(moved.max(rows.processed as i64));
                            if moved > max_rows {
                                let more = moved.saturating_sub(rows.processed as i64);
                                abort = Some(format!(
                                    "it changed {moved} rows in all -- the {} it named and {more} more that a \
                                     trigger, cascade, rule or function changed -- more than this agent may \
                                     change in one statement",
                                    rows.processed
                                ));
                            }
                        }
                        _ => {
                            abort = Some(
                                "the row-count backstop could not read the transaction's tuple \
                                 statistics, so this write cannot be proven bounded"
                                    .into(),
                            );
                        }
                    }
                }
                // The budget, against the rows this write really moved. The message names no
                // number: "may touch at most N" is what the model read to cut its slices.
                if abort.is_none() && kind != Kind::Read {
                    match budget {
                        Ok(Some((limit, used))) if used + moved_total.unwrap_or(0) > limit => {
                            abort = Some(
                                "it would exceed this agent's write budget for the current window; \
                                 an administrator can raise it (agent_gate.set_budget)"
                                    .into(),
                            );
                        }
                        Err(()) => {
                            abort = Some(
                                "the agent's write budget could not be read, so this write cannot be \
                                 proven within it"
                                    .into(),
                            );
                        }
                        _ => {}
                    }
                }
            }

            // The verified statement and its deferred constraints are done; leave the executing
            // window before the gate's own assertion checks run.
            drop(exec_guard);

            let mut assertions = Vec::new();
            if abort.is_none() && kind != Kind::Read && !bindings.is_empty() {
                let _checking = state::checking_assertions();
                for name in &bindings {
                    let found: Option<JsonB> = Spi::connect_mut(|client| {
                        client
                            .update(
                                "select agent_gate_internal._run_assertion($1)",
                                Some(1),
                                &[name.clone().into()],
                            )
                            .expect("assertion")
                            .first()
                            .get::<JsonB>(1)
                            .expect("assertion result")
                    });
                    let r = found.map(|j| j.0).unwrap_or(Value::Null);
                    let st = r["state"].as_str().unwrap_or("erroring").to_string();
                    if abort.is_none() && (st == "broken" || st == "erroring") {
                        abort = Some(format!(
                            "after the change, assertion {name} is {st}: {}",
                            r["detail"].as_str().unwrap_or("")
                        ));
                    }
                    assertions.push(r);
                }
            }
            // Before a row is handed back or a change kept -- after the statement, its deferred
            // constraints and the DBA's assertions (which run outside the floor): the session's
            // context is still its own, or this subtransaction goes, and the move with it (context.rs).
            crate::context::require(true);
            Outcome {
                rows,
                abort,
                assertions,
                moved: moved_total,
            }
        },
        |o| mode == Mode::Commit && kind != Kind::Read && o.abort.is_none(),
    );

    let ms = started.elapsed().as_secs_f64() * 1000.0;
    // The hint is what an agent fixes a proposal from: it travels structured,
    // not only folded into the reason text.
    let mut error = None;
    let (outcome, reason, rows, processed, truncated, assertions, moved) = match result {
        Err(f) => {
            error = Some(f.json());
            (
                "aborted",
                Some(format!("it ran and PostgreSQL raised {}", f.describe())),
                Vec::new(),
                None,
                None,
                Vec::new(),
                None,
            )
        }
        Ok(o) => {
            let outcome = if o.abort.is_some() {
                "aborted"
            } else if kind == Kind::Read {
                "read"
            } else if mode == Mode::Commit {
                "kept"
            } else {
                "rolled_back"
            };
            (
                outcome,
                o.abort,
                o.rows.rows,
                Some(o.rows.processed),
                Some(o.rows.truncated),
                o.assertions,
                o.moved,
            )
        }
    };

    let rows_affected = if kind == Kind::Read {
        None
    } else {
        processed.map(|n| n as i64)
    };
    let sample = if kind == Kind::Read {
        None
    } else {
        Some(Value::Array(
            rows.iter().take(SAMPLE_ROWS).cloned().collect(),
        ))
    };
    let execution = record_execution(
        proposal,
        mode,
        outcome,
        reason.clone(),
        rows_affected,
        Some(rows.len() as i32),
        truncated,
        Value::Array(assertions.clone()),
        sample,
        ms,
        moved,
    );
    if mode == Mode::Commit
        && outcome == "kept"
        && kind != Kind::Read
        && who.is_agent
        && budget_charged_at_commit()
    {
        state::spend_at_commit(&who.agent, moved.or(rows_affected).unwrap_or(0));
    }
    log!(
        "pg_agent_gate: agent={} proposal={} mode={} outcome={}",
        who.agent,
        proposal,
        mode.as_str(),
        outcome
    );

    json!({
        "proposal": proposal,
        "mode": mode.as_str(),
        "kind": kind.as_str(),
        "outcome": outcome,
        "reason": reason,
        "error": error,
        "rows_affected": rows_affected,
        "rows_returned": rows.len(),
        "truncated": truncated,
        "rows": rows,
        "assertions": assertions,
        "execution": execution,
        "duration_ms": ms,
        "note": if mode == Mode::DryRun {
            "nothing was kept; effects outside transactions (sequence values, session advisory locks) are not undone"
        } else {
            ""
        },
    })
}
