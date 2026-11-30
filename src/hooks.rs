// Copyright 2026 Manuel Reyes Bravo
// SPDX-License-Identifier: Apache-2.0

//! The gate itself: what plain SQL cannot do.
//!
//! A schema of functions can OFFER a safe path. It cannot make the unsafe path
//! disappear -- an agent holding a connection can always type `DELETE FROM`.
//! These hooks make it disappear: in a session that belongs to an agent, every
//! statement that reaches the parser must be `SELECT agent_gate.<verb>(...)`
//! with literals or parameters as arguments, transaction control, SHOW, or a SET
//! of a parameter on the allowlist (crate::SETTABLE_BY_AGENTS). The same allowlist
//! judges the parameters the session STARTED with: a startup parameter is not a
//! statement, so it is checked once, before the session's first statement is judged.
//! Everything else dies before it is planned.
//!
//! Four hooks, one rule. `post_parse_analyze` is the gate. `ProcessUtility`
//! and `ExecutorStart` are the second line, for anything that reaches
//! execution without a fresh parse (a cached plan, a utility statement issued
//! from C). `fmgr_hook` is the floor under verification: while the agent's SQL
//! runs, no SECURITY DEFINER function starts, however it was reached.
//!
//! The floor: code is judged where it starts. The checks of verify.rs read the statement's own
//! tree, and the tree is not where all the code is: a domain's CHECK, a table's CHECK or DEFAULT,
//! an index expression, an aggregate's transition function, a range type's subtype_diff, a trigger,
//! another function's body. No list of such places is ever complete, so the rule does not depend on
//! finding them: while the agent's SQL runs, every function is judged at the moment it starts, by
//! one function, `floor()`, on the two paths by which PostgreSQL starts a function --
//!   * the executor (`object_access`, OAT_FUNCTION_EXECUTE): every expression it evaluates,
//!     built-ins included, wherever the expression came from;
//!   * the function manager (`needs_floor` + `definer_guard`): a function C code calls through
//!     a cached FmgrInfo, with no executor around it -- the type cache, RI checks, triggers,
//!     index support. PostgreSQL asks `needs_fmgr_hook` when it looks such a function up, and
//!     calls `fmgr_hook` each time it starts. A built-in is looked up by the fast path that asks
//!     no hook; on these paths it is chosen by DDL only a superuser runs (operator classes, base
//!     types), or has a signature no built-in that changes state has (a range's subtype_diff).
//!
//! What the floor stops is said in `floor()`; whose function it is, is judged against the AGENT'S
//! role -- the session's login role -- and never the current user, which PostgreSQL switches to a
//! table's owner for an RI check.
//!
//! The whole session, not only the proposal. A session runs code outside the agent's SQL: a verb's
//! parameter of an agent-made domain runs the domain's CHECK when it is bound, before any verb, and
//! could move the tenant for the rest of the session. So the floor stands in every agent session
//! except while the gate's own SQL or the DBA's assertions run (state::floor_applies); a verb's
//! argument must be of a built-in type; and the session's context is checked around every verb
//! (context.rs). What an allow_ddl agent's DDL drops or alters is judged here too, object by object
//! (reach.rs).
//!
//! Outside the agent's session. PostgreSQL also runs code as its OWNER in sessions that are not
//! the agent's: ANALYZE, VACUUM FULL, REINDEX, CLUSTER and the autovacuum evaluate a table's index
//! expressions as the table's owner; a view or a rule writes with its owner's privileges; a
//! SECURITY DEFINER function or a trigger function runs as its owner. When that owner is an agent,
//! the agent's rights would be used with no proposal behind them. So, in a session that is not an
//! agent's, while the current user is a registered agent (a member of the `agent_gate_agents`
//! mark, see agents_mark()):
//!   * no function an agent owns starts (definer_guard, on the fmgr path; object_access, on the
//!     executor's);
//!   * no built-in starts that changes state outside counted rows, runs SQL from a text, or is
//!     set_config() -- the floor's own classes (outside_floor) -- whoever's code calls it;
//!   * nothing writes, with an agent's rights, to a relation that agent does not own
//!     (agent_rights_outside). Its own relations stay writable: an FK check locks the referenced
//!     row FOR KEY SHARE, which PostgreSQL counts as an UPDATE, as the referenced table's owner.
//! What this costs a DBA is in docs/limits.md: maintenance of a table whose index runs an agent's
//! code fails instead of running.
//!
//! What every other session pays. Once preloaded, these run on every statement of every session,
//! and almost none belong to an agent. In an agent's session the gate does its work; in any other
//! the hooks ask whether the current user is a member of the mark -- a lookup in the membership
//! list PostgreSQL already caches per backend -- once per function started, per relation written
//! and per non-built-in function looked up, and return.
//!
//! What it does not cover, here and in the README:
//! * the fast-path function-call protocol (PQfn) skips the parser; the
//!   object-access hook refuses, in an agent session, a fast-path call to
//!   anything but a verb (object_access, below).
//! * without the library loaded before the agent's first statement the gate
//!   fails OPEN, like Landlock. `whoami()` reports whether it is enforced.

use crate::state;
use pgrx::pg_sys::elog::PgLogLevel;
use pgrx::pg_sys::errcodes::PgSqlErrorCode;
use pgrx::pg_sys::panic::ErrorReport;
use pgrx::prelude::*;
use std::ffi::{c_char, CStr};

pub(crate) const VERBS: &[&str] = &[
    "discover",
    "propose",
    "dry_run",
    "commit",
    "propose_and_commit",
    "acts",
    "whoami",
];

const SHAPE: &str =
    "an agent session may only run SELECT agent_gate.<verb>(...) with literals or parameters";

static mut PREV_POST_PARSE: pg_sys::post_parse_analyze_hook_type = None;
static mut PREV_PROCESS_UTILITY: pg_sys::ProcessUtility_hook_type = None;
static mut PREV_EXECUTOR_START: pg_sys::ExecutorStart_hook_type = None;
static mut PREV_FMGR: pg_sys::fmgr_hook_type = None;
static mut PREV_NEEDS_FMGR: pg_sys::needs_fmgr_hook_type = None;
static mut PREV_OBJECT_ACCESS: pg_sys::object_access_hook_type = None;
static mut PREV_CHECK_PERMS: pg_sys::ExecutorCheckPerms_hook_type = None;
static mut INSTALLED: bool = false;

pub(crate) fn installed() -> bool {
    unsafe { INSTALLED }
}

pub(crate) unsafe fn install() {
    if INSTALLED {
        return;
    }
    PREV_POST_PARSE = pg_sys::post_parse_analyze_hook;
    pg_sys::post_parse_analyze_hook = Some(post_parse);
    PREV_PROCESS_UTILITY = pg_sys::ProcessUtility_hook;
    pg_sys::ProcessUtility_hook = Some(process_utility);
    PREV_EXECUTOR_START = pg_sys::ExecutorStart_hook;
    pg_sys::ExecutorStart_hook = Some(executor_start);
    PREV_FMGR = pg_sys::fmgr_hook;
    pg_sys::fmgr_hook = Some(definer_guard);
    PREV_NEEDS_FMGR = pg_sys::needs_fmgr_hook;
    pg_sys::needs_fmgr_hook = Some(needs_floor);
    PREV_OBJECT_ACCESS = pg_sys::object_access_hook;
    pg_sys::object_access_hook = Some(object_access);
    PREV_CHECK_PERMS = pg_sys::ExecutorCheckPerms_hook;
    pg_sys::ExecutorCheckPerms_hook = Some(agent_rights_outside);
    pg_sys::CacheRegisterSyscacheCallback(
        pg_sys::SysCacheIdentifier::AUTHOID as _,
        Some(mark_changed),
        pg_sys::Datum::from(0),
    );
    INSTALLED = true;
}

/// True only when the statement must be judged: an agent session, and none of
/// the gate's own SQL running. Allocation-free on the common path.
///
/// It is also where the SESSION is judged, before any of its statements: an agent
/// session that started with a parameter it may not hold -- `options=-c
/// app.tenant_id=2` -- would read under a context its role was not given, and no
/// statement of it shows that. Such a session fails closed: every statement is
/// refused, in all three hooks, because all three ask this first.
fn must_judge() -> bool {
    if state::sql_may_run() || !crate::agent_is_set() {
        return false;
    }
    crate::context::remember();
    if let Some(name) = crate::startup_parameter_not_settable() {
        refuse(
            &crate::current_agent().unwrap_or_default(),
            started_with(&name),
        );
    }
    true
}

fn started_with(name: &str) -> String {
    format!(
        "the connection set {name} when it started (a startup parameter, such as libpq's PGOPTIONS or a driver's \
         `options`): an agent session may only start with client formatting and time limits. Its context is set \
         on its role, and a superuser can add a parameter to agent_gate.settable"
    )
}

pub(crate) unsafe fn list_len(list: *mut pg_sys::List) -> i32 {
    if list.is_null() {
        0
    } else {
        pg_sys::list_length(list)
    }
}

unsafe fn nth<T>(list: *mut pg_sys::List, i: i32) -> *mut T {
    pg_sys::list_nth(list, i) as *mut T
}

pub(crate) fn refuse(agent: &str, why: String) -> ! {
    ErrorReport::new(
        PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
        format!("pg_agent_gate: this session belongs to agent \"{agent}\": it proposes, it does not execute"),
        "pg_agent_gate",
    )
    .set_detail(why)
    .set_hint(
        "Call agent_gate.propose(sql, intent), then agent_gate.dry_run(proposal) or \
         agent_gate.commit(proposal) -- or agent_gate.propose_and_commit(sql, intent) for both \
         in one call. agent_gate.discover() shows what this agent may touch.",
    )
    .report(PgLogLevel::ERROR);
    unreachable!()
}

// PostgreSQL 19 made the jumble state a const pointer in this hook.
#[cfg(feature = "pg18")]
type JumbleStatePtr = *mut pg_sys::JumbleState;
#[cfg(not(feature = "pg18"))]
type JumbleStatePtr = *const pg_sys::JumbleState;

#[pg_guard]
unsafe extern "C-unwind" fn post_parse(
    pstate: *mut pg_sys::ParseState,
    query: *mut pg_sys::Query,
    jstate: JumbleStatePtr,
) {
    if let Some(prev) = PREV_POST_PARSE {
        prev(pstate, query, jstate);
    }
    if query.is_null() || !must_judge() {
        return;
    }
    if let Some(agent) = crate::current_agent() {
        if let Err(why) = top_level_allowed(&*query) {
            refuse(&agent, why);
        }
    }
}

#[pg_guard]
#[allow(clippy::too_many_arguments)]
unsafe extern "C-unwind" fn process_utility(
    pstmt: *mut pg_sys::PlannedStmt,
    query_string: *const c_char,
    read_only_tree: bool,
    context: pg_sys::ProcessUtilityContext::Type,
    params: pg_sys::ParamListInfo,
    query_env: *mut pg_sys::QueryEnvironment,
    dest: *mut pg_sys::DestReceiver,
    qc: *mut pg_sys::QueryCompletion,
) {
    if !pstmt.is_null() && must_judge() {
        if let Some(agent) = crate::current_agent() {
            if let Err(why) = utility_allowed((*pstmt).utilityStmt) {
                refuse(&agent, why);
            }
        }
    }
    // A utility statement that fires while the gate is running a verified statement can only have
    // come from a trigger, constraint or function that statement reached -- a path the propose-time
    // walker does not see and that pg_stat_xact would not even count (a TRUNCATE, GRANT, ALTER or
    // DROP from there is uncounted and permanent). Refuse it, on the gate's own `executing` flag and
    // NOT on current_user (inside a SECURITY DEFINER function the agent is already the owner).
    if !pstmt.is_null() && state::executing() {
        // A SUBCOMMAND is part of a utility the gate is already running (e.g. the index an ALTER
        // TABLE builds), so it passes. The one utility the gate runs on purpose -- the verified
        // DDL for an allow_ddl agent, or its own SET CONSTRAINTS -- carries a one-shot allowance.
        // Anything else a trigger, constraint or function fires from here is nested and refused.
        if context != pg_sys::ProcessUtilityContext::PROCESS_UTILITY_SUBCOMMAND
            && !state::take_gate_utility()
        {
            let agent = crate::current_agent().unwrap_or_default();
            refuse(
                &agent,
                "a trigger, constraint or function reached by this statement tried to run a utility \
                 command (TRUNCATE, GRANT, a DDL, ...); the gate refuses nested utility"
                    .into(),
            );
        }
    }
    // An agent role has no members. The gate knows an agent session by agent_gate.agent, which
    // PostgreSQL applies when the agent role connects; a member of that role could SET ROLE into it
    // (or set_config('role', ...)) from a session of its own and have the agent's privileges with
    // no gate at all, past max_rows and unrecorded. Only members (and superusers, outside the gate
    // by design) can do that, so a statement that ADDS a membership in a registered agent role is
    // refused, whatever its form: GRANT, CREATE ROLE ... IN ROLE, ALTER GROUP ... ADD USER. Read
    // before and after, so an installation upgraded with memberships already in place can still
    // administer its roles while it revokes them (the upgrade warns); it only cannot add one.
    let watch = !pstmt.is_null() && changes_membership((*pstmt).utilityStmt);
    let before = if watch { agent_memberships() } else { None };
    match PREV_PROCESS_UTILITY {
        Some(prev) => prev(
            pstmt,
            query_string,
            read_only_tree,
            context,
            params,
            query_env,
            dest,
            qc,
        ),
        None => pg_sys::standard_ProcessUtility(
            pstmt,
            query_string,
            read_only_tree,
            context,
            params,
            query_env,
            dest,
            qc,
        ),
    }
    if let (Some(before), Some(after)) = (before, if watch { agent_memberships() } else { None }) {
        let added: Vec<&String> = after.iter().filter(|m| !before.contains(m)).collect();
        if !added.is_empty() {
            let added = added
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            error!(
                "pg_agent_gate: this would make a role a member of an agent role ({added}); a member \
                 can SET ROLE into it in a session the gate does not watch. An agent role has no \
                 members: each agent, or each seat of a broker, logs in as its own role"
            );
        }
    }
}

/// A utility statement that can add a member to a role.
unsafe fn changes_membership(stmt: *mut pg_sys::Node) -> bool {
    !stmt.is_null()
        && matches!(
            (*stmt).type_,
            pg_sys::NodeTag::T_GrantRoleStmt
                | pg_sys::NodeTag::T_CreateRoleStmt
                | pg_sys::NodeTag::T_AlterRoleStmt
        )
}

/// Every membership in a registered agent role ('agent <- member'), or None where the extension
/// is not installed in this database at 0.4.1 or later: the library is loaded cluster-wide, the
/// record is per database, and a newer library over an older schema enforces what that schema has.
fn agent_memberships() -> Option<Vec<String>> {
    let installed: Option<bool> = Spi::get_one(
        "select to_regprocedure('agent_gate_internal._agent_memberships()') is not null",
    )
    .ok()
    .flatten();
    if installed != Some(true) {
        return None;
    }
    crate::verbs::read_internal::<Vec<String>>(
        "select agent_gate_internal._agent_memberships()",
        &[],
    )
}

#[pg_guard]
unsafe extern "C-unwind" fn executor_start(query_desc: *mut pg_sys::QueryDesc, eflags: i32) {
    if !query_desc.is_null() && must_judge() {
        if let Some(agent) = crate::current_agent() {
            let ps = (*query_desc).plannedstmt;
            if !ps.is_null()
                && ((*ps).commandType != pg_sys::CmdType::CMD_SELECT
                    || (*ps).hasModifyingCTE
                    || plan_reads_relations((*ps).rtable))
            {
                refuse(
                    &agent,
                    "the executor was asked to run a plan that did not come through the gate"
                        .into(),
                );
            }
        }
    }
    match PREV_EXECUTOR_START {
        Some(prev) => prev(query_desc, eflags),
        None => pg_sys::standard_ExecutorStart(query_desc, eflags),
    }
}

/// The floor under no_opaque_function. The walker refuses a SECURITY DEFINER function the
/// statement calls, but not one reached through a body it cannot see: another function (an
/// IMMUTABLE wrapper passes the walker, and the planner even folds it at propose), a CHECK or
/// domain constraint, a column default the rewriter did not add, a generated column, an
/// expression index, a trigger.
///
/// Every SECURITY DEFINER call goes through fmgr_security_definer, which calls this hook before the
/// body runs (fmgr.c; no needs_fmgr_hook required). While SQL the AGENT wrote is running -- the
/// PROPOSAL counter: verification, the verified statement, its deferred constraints, an allowed
/// DDL -- such a call is refused, however it was reached. The gate's own SECURITY DEFINER functions
/// never run then (the record functions refuse unless PROPOSAL is down, and no verb runs inside a
/// proposal), so there is no exemption to get wrong. The common path is one atomic load.
#[pg_guard]
unsafe extern "C-unwind" fn definer_guard(
    event: pg_sys::FmgrHookEventType::Type,
    flinfo: *mut pg_sys::FmgrInfo,
    private: *mut pg_sys::Datum,
) {
    let agent = crate::agent_is_set();
    if agent
        && !flinfo.is_null()
        && (event == pg_sys::FmgrHookEventType::FHET_END
            || event == pg_sys::FmgrHookEventType::FHET_ABORT)
        && returns_event_trigger((*flinfo).fn_oid)
    {
        state::event_trigger_leave();
    }
    // Outside an agent's session, a function an agent owns does not start with an agent's rights
    // (the module comment). This is the path of what C code calls: an index expression under
    // ANALYZE, a trigger, a range's subtype_diff.
    if !agent
        && event == pg_sys::FmgrHookEventType::FHET_START
        && !flinfo.is_null()
        && is_agent_role(pg_sys::GetUserId())
        && proc_owner((*flinfo).fn_oid).is_some_and(|o| unsafe { is_agent_role(o) })
    {
        outside_refuse(format!("{}", function_name((*flinfo).fn_oid)));
    }
    let floor_on = agent && state::floor_applies();
    if event == pg_sys::FmgrHookEventType::FHET_START
        && (state::proposal_running() || floor_on)
        && !flinfo.is_null()
    {
        if let Some(name) = security_definer_name((*flinfo).fn_oid) {
            ErrorReport::new(
                PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
                format!(
                    "pg_agent_gate: the proposal reached SECURITY DEFINER function {name}, which would run \
                     as its owner; it was stopped before it ran"
                ),
                "pg_agent_gate",
            )
            .set_detail(
                "it was reached through a body the gate cannot check -- another function, a constraint, a \
                 default, a generated column, an index expression or a trigger -- so its effect would be \
                 neither verified nor bound to the agent's tenant",
            )
            .set_hint("Do not place a SECURITY DEFINER function where an agent's statement reaches it.")
            .report(PgLogLevel::ERROR);
        }
        // The floor on the function manager's path. A function C code calls through a cached
        // FmgrInfo never meets the executor's hook: an allow_ddl agent's own plpgsql function, set
        // as a range type's subtype_diff, runs from the type cache while a GiST index is built,
        // where it could move the tenant or write past max_rows. Such a function reaches this
        // hook because needs_floor() asked for it when it was looked up.
        if floor_on {
            if let Some(what) = floor((*flinfo).fn_oid) {
                stop(what);
            }
        }
        if agent && returns_event_trigger((*flinfo).fn_oid) {
            state::event_trigger_enter();
        }
    }
    if let Some(prev) = PREV_FMGR {
        prev(event, flinfo, private);
    }
}

/// needs_fmgr_hook: asked when a function that is not a fast-path built-in is looked up, for the
/// executor and for C code alike. In an agent's session, a user function the floor would stop is
/// routed through fmgr_security_definer, so that definer_guard sees each call however it is made.
/// The verdict is the function's own (its owner, its language, its SET clause), not the moment's,
/// because the lookup can be cached long before the call: the type cache keeps it for the session.
/// Only such functions pay for the detour; every other session pays one load.
#[pg_guard]
unsafe extern "C-unwind" fn needs_floor(oid: pg_sys::Oid) -> bool {
    if let Some(prev) = PREV_NEEDS_FMGR {
        if prev(oid) {
            return true;
        }
    }
    if oid.to_u32() < pg_sys::FirstNormalObjectId || !pg_sys::IsTransactionState() {
        return false;
    }
    if !crate::agent_is_set() {
        // Outside an agent's session, route the functions an agent owns, so that definer_guard
        // sees each start, whatever user it starts as.
        return proc_owner(oid).is_some_and(|o| unsafe { is_agent_role(o) });
    }
    crate::context::remember();
    // Routed: what the floor stops; an event trigger's function, so that definer_guard knows when
    // the DBA's event-trigger code runs; a LANGUAGE internal function, which is a built-in under
    // another name and is judged as that built-in each time it starts; and a volatile function an
    // object of the agent's calls, judged by the statement running each time it starts.
    let j = user_judgment(oid);
    j.stop.is_some() || j.event_trigger || j.builtin.is_some() || j.planted.is_some()
}

fn stop(what: String) -> ! {
    ErrorReport::new(
        PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
        format!("pg_agent_gate: the proposal reached {what}; it was stopped before it ran"),
        "pg_agent_gate",
    )
    .set_detail(
        "it was reached where the gate's checks do not look -- SQL given as text, the body of another \
         function, a constraint, a default, an index expression, a type's support function, an \
         aggregate or a trigger -- so its effect would be neither verified, counted, nor bound to the \
         agent's tenant",
    )
    .report(PgLogLevel::ERROR);
    unreachable!()
}

/// `schema.name` of the function if it is SECURITY DEFINER, else None. Read from the syscache: this
/// runs inside the function manager, where SPI is not an option.
unsafe fn security_definer_name(oid: pg_sys::Oid) -> Option<String> {
    let tup = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::PROCOID as _,
        pg_sys::Datum::from(oid),
    );
    if tup.is_null() {
        return None;
    }
    let form = pg_sys::heap_tuple_get_struct::<pg_sys::FormData_pg_proc>(tup);
    let secdef = (*form).prosecdef;
    let nsp = (*form).pronamespace;
    let name = CStr::from_ptr((*form).proname.data.as_ptr())
        .to_string_lossy()
        .into_owned();
    pg_sys::ReleaseSysCache(tup);
    if !secdef {
        return None;
    }
    let schema = pg_sys::get_namespace_name(nsp);
    let schema = if schema.is_null() {
        "?".into()
    } else {
        CStr::from_ptr(schema).to_string_lossy().into_owned()
    };
    Some(format!("{schema}.{name}()"))
}

unsafe fn plan_reads_relations(rtable: *mut pg_sys::List) -> bool {
    (0..list_len(rtable)).any(|i| {
        (*nth::<pg_sys::RangeTblEntry>(rtable, i)).rtekind == pg_sys::RTEKind::RTE_RELATION
    })
}

unsafe fn top_level_allowed(q: &pg_sys::Query) -> Result<(), String> {
    match q.commandType {
        pg_sys::CmdType::CMD_UTILITY => utility_allowed(q.utilityStmt),
        pg_sys::CmdType::CMD_SELECT => select_allowed(q),
        pg_sys::CmdType::CMD_INSERT => {
            Err("INSERT does not reach the database from an agent session".into())
        }
        pg_sys::CmdType::CMD_UPDATE => {
            Err("UPDATE does not reach the database from an agent session".into())
        }
        pg_sys::CmdType::CMD_DELETE => {
            Err("DELETE does not reach the database from an agent session".into())
        }
        pg_sys::CmdType::CMD_MERGE => {
            Err("MERGE does not reach the database from an agent session".into())
        }
        _ => Err(SHAPE.into()),
    }
}

unsafe fn utility_allowed(stmt: *mut pg_sys::Node) -> Result<(), String> {
    if stmt.is_null() {
        return Err(SHAPE.into());
    }
    match (*stmt).type_ {
        pg_sys::NodeTag::T_VariableShowStmt => Ok(()),
        pg_sys::NodeTag::T_TransactionStmt => {
            // Not two-phase commit: a prepared transaction outlives the session, and when
            // ROLLBACK PREPARED later takes the agent's record with it, no callback of this backend
            // is there to write down what was lost.
            let t = &*(stmt as *mut pg_sys::TransactionStmt);
            match t.kind {
                pg_sys::TransactionStmtKind::TRANS_STMT_PREPARE
                | pg_sys::TransactionStmtKind::TRANS_STMT_COMMIT_PREPARED
                | pg_sys::TransactionStmtKind::TRANS_STMT_ROLLBACK_PREPARED => Err(
                    "two-phase commit is not available to an agent session: a prepared transaction outlives it"
                        .into(),
                ),
                _ => Ok(()),
            }
        }
        pg_sys::NodeTag::T_VariableSetStmt => {
            let v = &*(stmt as *mut pg_sys::VariableSetStmt);
            let name = if v.name.is_null() {
                String::new()
            } else {
                CStr::from_ptr(v.name).to_string_lossy().to_lowercase()
            };
            // An ALLOWLIST, not a list of forbidden names: what an agent session
            // may change is client formatting and time limits (crate::SETTABLE_BY_AGENTS,
            // plus whatever a superuser added to agent_gate.settable). Everything
            // else is refused -- who is acting (`role`, `session_authorization`,
            // `agent_gate.*`), and, just as important, whatever the application
            // decides with: a policy over current_setting('app.tenant_id') is the
            // ordinary way to separate tenants, and no denylist can name the
            // parameters an application invents (measured; tests/rls_isolation.sh).
            //
            // A nameless statement -- RESET ALL, SET SESSION CHARACTERISTICS with no
            // parameter -- goes back to what the ROLE was given, which is where an
            // agent's context is supposed to come from, so it passes.
            if name.is_empty() || crate::settable(&name) {
                Ok(())
            } else {
                Err(format!(
                    "SET {name} is not one an agent session may change: an agent's context is set on its role, \
                     and a superuser can add a parameter to agent_gate.settable"
                ))
            }
        }
        // A connection pool's reset. DISCARD ALL is PgBouncer's server_reset_query and what
        // Npgsql's pool sends when a connection is handed back; refused, an agent's pooled
        // connection would fail on every reuse. What it resets is the session's own
        // and nothing else: its parameters go back to what the ROLE was given (RESET ALL, which
        // passes), SESSION AUTHORIZATION to the role it logged in as -- the agent -- and it drops
        // the session's prepared statements, plans, temporary tables, LISTENs and advisory locks.
        // It reads and writes no row, cannot run inside a transaction (so not inside a verb), and
        // a temporary table it drops is the agent's own. DEALLOCATE drops the session's own
        // prepared statements, which is what a driver's statement cache sends.
        pg_sys::NodeTag::T_DiscardStmt | pg_sys::NodeTag::T_DeallocateStmt => Ok(()),
        other => Err(format!(
            "{other:?} is not one of the gate's verbs ({})",
            VERBS.join(", ")
        )),
    }
}

unsafe fn select_allowed(q: &pg_sys::Query) -> Result<(), String> {
    let decorated = q.hasSubLinks
        || q.hasModifyingCTE
        || q.hasAggs
        || q.hasWindowFuncs
        || q.hasTargetSRFs
        || q.hasForUpdate
        || q.hasRecursive
        || !q.cteList.is_null()
        || !q.setOperations.is_null()
        || !q.havingQual.is_null()
        || !q.groupClause.is_null()
        || !q.sortClause.is_null()
        || !q.distinctClause.is_null()
        || !q.windowClause.is_null()
        || !q.limitCount.is_null()
        || !q.limitOffset.is_null()
        || !q.rowMarks.is_null()
        || (!q.jointree.is_null() && !(*q.jointree).quals.is_null());
    if decorated {
        return Err(SHAPE.into());
    }

    // Either `SELECT agent_gate.verb(...)` or `SELECT * FROM agent_gate.verb(...)`.
    let from_function = match list_len(q.rtable) {
        0 => false,
        1 => {
            let rte = &*nth::<pg_sys::RangeTblEntry>(q.rtable, 0);
            if rte.rtekind != pg_sys::RTEKind::RTE_FUNCTION || list_len(rte.functions) != 1 {
                return Err(SHAPE.into());
            }
            let rtf = &*nth::<pg_sys::RangeTblFunction>(rte.functions, 0);
            verb_call(rtf.funcexpr)?;
            true
        }
        _ => return Err(SHAPE.into()),
    };

    let targets = list_len(q.targetList);
    if targets == 0 {
        return Err(SHAPE.into());
    }
    for i in 0..targets {
        let te = &*nth::<pg_sys::TargetEntry>(q.targetList, i);
        let expr = te.expr as *mut pg_sys::Node;
        if from_function {
            if expr.is_null() || (*expr).type_ != pg_sys::NodeTag::T_Var {
                return Err(SHAPE.into());
            }
        } else {
            verb_call(expr)?;
        }
    }
    Ok(())
}

unsafe fn verb_call(node: *mut pg_sys::Node) -> Result<(), String> {
    if node.is_null() || (*node).type_ != pg_sys::NodeTag::T_FuncExpr {
        return Err(SHAPE.into());
    }
    let f = &*(node as *mut pg_sys::FuncExpr);
    let gate = pg_sys::get_namespace_oid(c"agent_gate".as_ptr(), true);
    let name_ptr = pg_sys::get_func_name(f.funcid);
    let name = if name_ptr.is_null() {
        String::from("?")
    } else {
        CStr::from_ptr(name_ptr).to_string_lossy().into_owned()
    };
    if pg_sys::get_func_namespace(f.funcid) != gate || !VERBS.contains(&name.as_str()) {
        return Err(format!(
            "{name}() is not one of the gate's verbs ({})",
            VERBS.join(", ")
        ));
    }
    for i in 0..list_len(f.args) {
        simple_argument(nth::<pg_sys::Node>(f.args, i))?;
    }
    Ok(())
}

/// Literals and parameters, the relabels and array constructors the parser wraps
/// them in, and -- only -- the implicit cast the parser inserts to coerce a
/// constant to the verb's own parameter type through a built-in function. An
/// explicit cast, an I/O conversion cast, or any cast through a non-built-in
/// function is code of the agent's own choosing: it runs while this argument is
/// evaluated, before verify() raises the proposal flag, so the definer guard
/// would not see it. All of those are refused here.
unsafe fn simple_argument(node: *mut pg_sys::Node) -> Result<(), String> {
    const ARGS: &str =
        "arguments of a verb must be literals or parameters, not expressions that run code";
    if node.is_null() {
        return Err(ARGS.into());
    }
    match (*node).type_ {
        pg_sys::NodeTag::T_Const => built_in_type((*(node as *mut pg_sys::Const)).consttype),
        pg_sys::NodeTag::T_Param => built_in_type((*(node as *mut pg_sys::Param)).paramtype),
        pg_sys::NodeTag::T_RelabelType => {
            simple_argument((*(node as *mut pg_sys::RelabelType)).arg as *mut pg_sys::Node)
        }
        pg_sys::NodeTag::T_ArrayExpr => {
            let a = &*(node as *mut pg_sys::ArrayExpr);
            for i in 0..list_len(a.elements) {
                simple_argument(nth::<pg_sys::Node>(a.elements, i))?;
            }
            Ok(())
        }
        pg_sys::NodeTag::T_FuncExpr => {
            let f = &*(node as *mut pg_sys::FuncExpr);
            if !implicit_catalog_cast(f) {
                return Err(ARGS.into());
            }
            for i in 0..list_len(f.args) {
                simple_argument(nth::<pg_sys::Node>(f.args, i))?;
            }
            Ok(())
        }
        // An array coerced element by element. pgjdbc binds a String[] as varchar[], and the
        // parser coerces it to the verb's text[] with an ArrayCoerceExpr whose per-element step is
        // a relabel: no code of anyone's runs. Without this arm every Java client passing
        // parameters as a String[] would be refused. Accepted only as the parser's
        // implicit coercion to a built-in array type, whose step is a relabel or the parser's own
        // implicit cast through a pg_catalog function -- the rules a scalar argument is held to.
        pg_sys::NodeTag::T_ArrayCoerceExpr => {
            let a = &*(node as *mut pg_sys::ArrayCoerceExpr);
            if a.coerceformat != pg_sys::CoercionForm::COERCE_IMPLICIT_CAST {
                return Err(ARGS.into());
            }
            element_step(a.elemexpr as *mut pg_sys::Node)?;
            built_in_type(a.resulttype)?;
            simple_argument(a.arg as *mut pg_sys::Node)
        }
        _ => Err(ARGS.into()),
    }
}

/// The cast the parser inserts on its own, through a built-in function.
unsafe fn implicit_catalog_cast(f: &pg_sys::FuncExpr) -> bool {
    let catalog = pg_sys::get_namespace_oid(c"pg_catalog".as_ptr(), false);
    f.funcformat == pg_sys::CoercionForm::COERCE_IMPLICIT_CAST
        && pg_sys::get_func_namespace(f.funcid) == catalog
}

/// The per-element step of an ArrayCoerceExpr: the element itself (CaseTestExpr), relabelled or
/// passed through the parser's implicit cast of a built-in function, with built-in constants
/// beside it (a typmod, an explicit flag). Anything else -- an I/O conversion, a cast through a
/// user function -- is code, and refused.
unsafe fn element_step(node: *mut pg_sys::Node) -> Result<(), String> {
    const STEP: &str =
        "arguments of a verb must be literals or parameters, not expressions that run code";
    if node.is_null() {
        return Err(STEP.into());
    }
    match (*node).type_ {
        pg_sys::NodeTag::T_CaseTestExpr => Ok(()),
        pg_sys::NodeTag::T_RelabelType => {
            element_step((*(node as *mut pg_sys::RelabelType)).arg as *mut pg_sys::Node)
        }
        pg_sys::NodeTag::T_Const => built_in_type((*(node as *mut pg_sys::Const)).consttype),
        pg_sys::NodeTag::T_FuncExpr => {
            let f = &*(node as *mut pg_sys::FuncExpr);
            if !implicit_catalog_cast(f) {
                return Err(STEP.into());
            }
            for i in 0..list_len(f.args) {
                element_step(nth::<pg_sys::Node>(f.args, i))?;
            }
            Ok(())
        }
        _ => Err(STEP.into()),
    }
}

/// A verb's argument has a built-in type. A value of a type someone created runs that type's code
/// when it is made: a domain's CHECK, when a parameter `$1::ddl.dtext` is bound over the extended
/// protocol -- before this hook has seen the statement and before any verb starts. A domain whose
/// CHECK calls set_config() could move app.tenant_id there, and an agent granted USAGE on it would
/// read the other tenant's rows. The floor stands for the whole session and stops that call
/// (state::floor_applies); this refuses the shape as well, because no verb takes anything but
/// text, integers and text arrays.
fn built_in_type(t: pg_sys::Oid) -> Result<(), String> {
    if t.to_u32() < pg_sys::FirstNormalObjectId {
        Ok(())
    } else {
        Err(format!(
            "an argument of a verb is of type {}, which is not a built-in type: its input function or a domain's \
             CHECK would run when the value is bound, before the gate judges anything",
            unsafe { type_name(t) }
        ))
    }
}

unsafe fn type_name(t: pg_sys::Oid) -> String {
    let p = pg_sys::format_type_be(t);
    if p.is_null() {
        format!("{}", t.to_u32())
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// Fast path. A fast-path function call (libpq's PQfn) reaches no parser and no executor, so none
/// of the gate's other hooks sees it: through it an agent could call set_config() and move the
/// tenant its row-level policies read. The function manager invokes this hook for a fast-path
/// call (tcop/fastpath.c), with no client query running. In an agent session, outside the gate's
/// own work, only the verbs pass. The executor invokes the same hook for every function of a
/// query; a query in an agent session is already a verb call that post_parse admitted, and an
/// implicit cast of its arguments must not be refused, so only fast path is judged here.
#[pg_guard]
unsafe extern "C-unwind" fn object_access(
    access: pg_sys::ObjectAccessType::Type,
    class_id: pg_sys::Oid,
    object_id: pg_sys::Oid,
    sub_id: std::ffi::c_int,
    arg: *mut std::ffi::c_void,
) {
    // The floor under no_hidden_sql, keeps_its_context and no_opaque_function. The executor
    // invokes this hook for every function it is about to run -- built-ins included, unlike
    // fmgr_hook -- wherever the function sits: the statement, the SQL query_to_xml() parses from a
    // text, the body of another function, a CHECK constraint, a default, an index expression, the
    // planner folding an IMMUTABLE call. The checks of verify.rs see only the statement's own tree,
    // and set_config() can be reached through the rest: query_to_xml() over a text, a function
    // marked STABLE that calls it, an allow_ddl agent's function in a CHECK of its own table.
    // This is one of the floor's two paths (see the module comment and floor()): a domain's CHECK
    // and an aggregate's transition function come here too, and what C code calls through a cache
    // goes to definer_guard.
    // Outside an agent's session, with an agent's rights, no proposal authorizes anything: no
    // function of an agent's starts, and no built-in that changes state outside counted rows, runs
    // SQL from a text or sets a parameter -- whoever's code calls it (a DBA's index function that
    // calls nextval() on a table an agent owns).
    if access == pg_sys::ObjectAccessType::OAT_FUNCTION_EXECUTE
        && !crate::agent_is_set()
        && is_agent_role(pg_sys::GetUserId())
    {
        if let Some(what) = outside_floor(object_id) {
            outside_refuse(what);
        }
    }
    if access == pg_sys::ObjectAccessType::OAT_FUNCTION_EXECUTE && crate::agent_is_set() {
        crate::context::remember();
        if state::floor_applies() {
            if let Some(what) = floor(object_id) {
                stop(what);
            }
        }
    }
    // What an agent's DDL reaches: see reach.rs. A DROP ... CASCADE is judged
    // object by object as PostgreSQL removes it, while it still exists; what an ALTER changed and
    // what the DDL created are noted, and judged when the DDL has run.
    if crate::agent_is_set() && crate::reach::watching() {
        match access {
            pg_sys::ObjectAccessType::OAT_DROP => {
                if let Some(why) = crate::reach::dropped(class_id, object_id, sub_id) {
                    crate::reach::refuse(why);
                }
            }
            pg_sys::ObjectAccessType::OAT_POST_ALTER => crate::reach::altered(class_id, object_id),
            pg_sys::ObjectAccessType::OAT_POST_CREATE => crate::reach::created(class_id, object_id),
            _ => {}
        }
    }
    if access == pg_sys::ObjectAccessType::OAT_FUNCTION_EXECUTE && fastpath_call() && must_judge() {
        let (schema, name) = function_identity(object_id);
        if !(schema == "agent_gate" && VERBS.contains(&name.as_str())) {
            refuse(
                &crate::current_agent().unwrap_or_default(),
                format!("a fast-path function call reached {schema}.{name}(), and an agent session calls only the gate's verbs"),
            );
        }
    }
    if let Some(prev) = PREV_OBJECT_ACCESS {
        prev(access, class_id, object_id, sub_id, arg);
    }
}

/// What the floor stops, named, or None. Wherever a function starts in an agent session
/// (state::floor_applies: the whole session but the gate's own SQL and the DBA's assertions):
///   * set_config(), which moves a parameter the agent's row-level policies may read;
///   * one that runs SQL from a text (verify::SQL_FROM_TEXT), built-in or not;
///   * a built-in that changes state outside the rows the gate counts (verify::state_change): every
///     VOLATILE built-in that is not on a reviewed list of those that change nothing, so a signal
///     or an administration function nobody named, such as pg_terminate_backend(), is stopped by
///     default. nextval(), a transaction advisory lock and a notification are a write's business
///     and stopped only in a read;
///   * a user function the agent can alter (owned by a role the AGENT'S role is a member of, with
///     or without INHERIT) -- what it is marked is the adversary's own claim -- or whose SET clause
///     sets a parameter that carries the context a policy reads (verify::set_clause_allowed);
///   * a LANGUAGE internal user function is judged as the built-in its C symbol names;
///   * a VOLATILE user function of another role's that the agent placed:
///     one that an object the agent can alter calls -- its domain's CHECK, a default, a generated
///     column, an index, a constraint, a policy, a trigger, a view, an operator, a type's support
///     function. Code the agent planted is the agent's code, judged as if the statement called it
///     (see planted_verdict).
///
/// A volatile user function of the DBA's that only the DBA's objects call is not stopped here: it
/// is the call the DBA placed there, and what it writes is counted (the backstop in verbs.rs, for a
/// DDL too); the floor under SECURITY DEFINER is definer_guard. Read from the syscache:
/// this runs inside the executor and the function manager, where SPI is not an option.
unsafe fn floor(oid: pg_sys::Oid) -> Option<String> {
    let target = if oid.to_u32() >= pg_sys::FirstNormalObjectId {
        let j = user_judgment(oid);
        if j.stop.is_some() {
            return j.stop;
        }
        match j.builtin {
            Some(b) => b,
            None => return j.planted.and_then(|c| planted_verdict(oid, c)),
        }
    } else {
        oid
    };
    if target == pg_sys::Oid::from(pg_sys::F_SET_CONFIG) {
        return Some(format!(
            "{}, which would change a parameter the agent's row-level policies may read",
            function_name(oid)
        ));
    }
    let kind = state::running_kind();
    match builtin_class(target) {
        Builtin::Plain => None,
        Builtin::SqlFromText => Some(format!(
            "{}, which runs SQL it receives as text where no check of the gate sees it",
            function_name(oid)
        )),
        Builtin::ChangesState(crate::verify::StateChange::InARead)
            if matches!(kind, state::RUNNING_WRITE | state::RUNNING_DDL) =>
        {
            None
        }
        Builtin::ChangesState(crate::verify::StateChange::InARead)
            if kind == state::RUNNING_TRIAL =>
        {
            // The DBA's event-trigger code is judged as the DDL that fired it (state::in_event_trigger),
            // and a sequence the trial itself created vanishes with it: serial numbers the rows of a
            // new column the way an identity column does (reach::nextval_in_trial checks, after the
            // trial, that no sequence that existed before it was taken).
            if state::in_event_trigger()
                || (target == pg_sys::Oid::from(pg_sys::F_NEXTVAL)
                    && crate::reach::nextval_in_trial())
            {
                None
            } else {
                Some(format!(
                    "{}, which changes state, and proposing changes nothing",
                    function_name(oid)
                ))
            }
        }
        Builtin::ChangesState(crate::verify::StateChange::InARead) => Some(format!(
            "{}, which changes state, and a read changes nothing",
            function_name(oid)
        )),
        Builtin::ChangesState(crate::verify::StateChange::Always) => Some(format!(
            "{}, which changes state outside the rows the gate counts",
            function_name(oid)
        )),
    }
}

/// A volatile function of another role's that an object of the agent's calls (Judgment::planted):
/// judged as the statement's own call would be. A function whose body PostgreSQL's executor runs
/// (SQL, PL/pgSQL) is judged like nextval(): its own statements meet the floor one by one and its
/// rows are counted, so a write may run it and a read or a proposal may not. Any other -- C, an
/// untrusted language -- is native code like a built-in, and an unreviewed volatile built-in
/// changes state outside the rows the gate counts: stopped in every statement. pg_trgm's
/// set_limit() in an agent's domain CHECK would move the session's similarity threshold from a
/// write, and pg_prewarm's autoprewarm_dump_now() there would write a file on the server from a
/// read.
unsafe fn planted_verdict(oid: pg_sys::Oid, c: crate::verify::StateChange) -> Option<String> {
    const PLACED: &str = "a volatile function that an object of this agent's calls -- a domain's CHECK, a \
                          default, a generated column, an index, a constraint, a policy, a trigger, a \
                          view, a type -- and code the agent placed is judged as the agent's own";
    let kind = state::running_kind();
    match c {
        crate::verify::StateChange::InARead
            if matches!(kind, state::RUNNING_WRITE | state::RUNNING_DDL) =>
        {
            None
        }
        crate::verify::StateChange::InARead => Some(format!(
            "{}, {PLACED}: it may change state, and a read or a proposal changes nothing",
            function_name(oid)
        )),
        crate::verify::StateChange::Always => Some(format!(
            "{}, {PLACED}: it is native code whose changes fall outside the rows the gate counts",
            function_name(oid)
        )),
    }
}

#[derive(Clone, Copy)]
enum Builtin {
    Plain,
    SqlFromText,
    ChangesState(crate::verify::StateChange),
}

thread_local! {
    /// What each built-in is, by OID. A built-in (OID below FirstNormalObjectId) is fixed at initdb,
    /// so the answer is read once per backend: the executor asks for every function it starts,
    /// often once per row, and a catalog read copies the function's whole body.
    static BUILTINS: std::cell::RefCell<std::collections::HashMap<u32, Builtin>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

unsafe fn builtin_class(oid: pg_sys::Oid) -> Builtin {
    if let Some(b) = BUILTINS.with(|m| m.borrow().get(&oid.to_u32()).copied()) {
        return b;
    }
    let tup = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::PROCOID as _,
        pg_sys::Datum::from(oid),
    );
    if tup.is_null() {
        return Builtin::Plain;
    }
    let form = pg_sys::heap_tuple_get_struct::<pg_sys::FormData_pg_proc>(tup);
    let lang = (*form).prolang.to_u32();
    let in_catalog = (*form).pronamespace == pg_sys::Oid::from(pg_sys::PG_CATALOG_NAMESPACE);
    let volatile = (*form).provolatile as u8 == b'v';
    let system_only = crate::verify::called_by_the_system_only((*form).prorettype.to_u32());
    let name = CStr::from_ptr((*form).proname.data.as_ptr())
        .to_string_lossy()
        .into_owned();
    let from_text = (lang == 12 || lang == 13) && prosrc_runs_sql(tup, lang);
    pg_sys::ReleaseSysCache(tup);
    let b = if from_text {
        Builtin::SqlFromText
    } else if let Some(c) = in_catalog
        .then(|| crate::verify::state_change(&name, volatile, system_only))
        .flatten()
    {
        Builtin::ChangesState(c)
    } else {
        Builtin::Plain
    };
    BUILTINS.with(|m| m.borrow_mut().insert(oid.to_u32(), b));
    b
}

/// The C entry point of an internal or C function, compared with SQL_FROM_TEXT. Only those two
/// languages name a C symbol in prosrc, so only they are read: a plpgsql body can be megabytes.
unsafe fn prosrc_runs_sql(tup: pg_sys::HeapTuple, lang: u32) -> bool {
    match prosrc(tup) {
        Some(src) => crate::verify::runs_sql_from_text(lang, &src),
        None => false,
    }
}

unsafe fn prosrc(tup: pg_sys::HeapTuple) -> Option<String> {
    let mut isnull = false;
    let src = pg_sys::SysCacheGetAttr(
        pg_sys::SysCacheIdentifier::PROCOID as _,
        tup,
        pg_sys::Anum_pg_proc_prosrc as _,
        &mut isnull,
    );
    if isnull {
        return None;
    }
    let c = pg_sys::text_to_cstring(src.cast_mut_ptr::<pg_sys::text>());
    let s = CStr::from_ptr(c).to_string_lossy().into_owned();
    pg_sys::pfree(c.cast());
    Some(s)
}

/// The floor's verdict on a USER function (OID >= FirstNormalObjectId): what it is, not where it
/// was reached. Used by both paths and by needs_floor, so it allocates nothing on a plain function it
/// lets through, except to read a C or internal function's entry point or a SET clause that is there.
struct Judgment {
    /// Stop it, saying why.
    stop: Option<String>,
    /// A LANGUAGE internal function: the built-in its C symbol names, judged in its place. Only a
    /// superuser creates one, and it is that built-in under another name and marking -- intagg's
    /// int_agg_state() is array_agg_transfn() marked VOLATILE.
    builtin: Option<pg_sys::Oid>,
    /// It returns event_trigger: a superuser's event-trigger function (state::in_event_trigger).
    event_trigger: bool,
    /// A VOLATILE function of another role's that an object of the agent's calls (planted_verdict):
    /// how it is judged -- InARead for a body the executor runs, Always for native code.
    planted: Option<crate::verify::StateChange>,
}

unsafe fn user_judgment(oid: pg_sys::Oid) -> Judgment {
    let mut j = Judgment {
        stop: None,
        builtin: None,
        event_trigger: false,
        planted: None,
    };
    let tup = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::PROCOID as _,
        pg_sys::Datum::from(oid),
    );
    if tup.is_null() {
        return j;
    }
    let form = pg_sys::heap_tuple_get_struct::<pg_sys::FormData_pg_proc>(tup);
    let lang = (*form).prolang.to_u32();
    let owner = (*form).proowner;
    j.event_trigger = (*form).prorettype.to_u32() == EVENT_TRIGGER_TYPE;
    let plain_function = (*form).prokind as u8 == b'f';
    let volatile = (*form).provolatile as u8 == b'v';
    let src = if lang == 12 || lang == 13 {
        prosrc(tup)
    } else {
        None
    };
    let from_text = src
        .as_deref()
        .is_some_and(|s| crate::verify::runs_sql_from_text(lang, s));
    if lang == 12 && plain_function && !from_text {
        if let Some(s) = src.as_deref() {
            j.builtin = builtin_named(s);
        }
    }
    // The agent's role, not GetUserId(). An RI check runs as the referenced table's owner
    // (SetUserIdAndSecContext), and a superuser owner can alter every function: asked of that
    // role, citext's equality operator would be "the agent's", and every write to a table with a
    // citext foreign key would be refused. The agent is the session's login role: an agent
    // session can SET neither ROLE nor SESSION AUTHORIZATION (the allowlist), and an agent role
    // has no members.
    // Membership, not inherited privileges: an agent that belongs to a role WITHOUT INHERIT may
    // still hand its function to it (ALTER FUNCTION ... OWNER TO needs only SET), and
    // has_privs_of_role would then call the agent's own STABLE wrapper over a DELETE "the DBA's".
    // What the agent wrote stays its own claim whoever owns it now: is_member_of_role ignores
    // INHERIT, and ADMIN OPTION is a membership too since PostgreSQL 16.
    let alterable = pg_sys::is_member_of_role(pg_sys::GetSessionUserId(), owner);
    let bad_set = if from_text
        || alterable
        || pg_sys::heap_attisnull(
            tup,
            pg_sys::Anum_pg_proc_proconfig as _,
            std::ptr::null_mut(),
        ) {
        None
    } else {
        let mut isnull = false;
        let d = pg_sys::SysCacheGetAttr(
            pg_sys::SysCacheIdentifier::PROCOID as _,
            tup,
            pg_sys::Anum_pg_proc_proconfig as _,
            &mut isnull,
        );
        if isnull {
            None
        } else {
            Vec::<Option<String>>::from_polymorphic_datum(d, false, pg_sys::TEXTARRAYOID)
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .map(|c| c.split('=').next().unwrap_or_default().to_string())
                .find(|p| !crate::verify::set_clause_allowed(p))
        }
    };
    pg_sys::ReleaseSysCache(tup);
    if from_text {
        j.stop = Some(format!(
            "{}, which runs SQL it receives as text where no check of the gate sees it",
            function_name(oid)
        ));
    } else if alterable {
        j.stop = Some(format!(
            "{}, a function this agent can alter, so what it is marked is its own claim",
            function_name(oid)
        ));
    } else if let Some(p) = bad_set {
        j.stop = Some(format!(
            "{}, whose SET clause sets {p}, which carries the context a policy may read",
            function_name(oid)
        ));
    } else if volatile && lang != 12 && crate::reach::called_by_agent_object(oid) {
        // Only a volatile function pays for the lookup, and only in an agent's session.
        let executor_runs_it = lang == SQL_LANGUAGE
            || pg_sys::get_language_oid(c"plpgsql".as_ptr(), true).to_u32() == lang;
        j.planted = Some(if executor_runs_it {
            crate::verify::StateChange::InARead
        } else {
            crate::verify::StateChange::Always
        });
    }
    j
}

/// pg_language.dat: sql. Fixed since PostgreSQL 7.x.
const SQL_LANGUAGE: u32 = 14;

thread_local! {
    /// The built-in each C symbol of LANGUAGE internal names. fmgr_internal_function() scans the
    /// whole built-in table, and an internal function used as an aggregate's transition function
    /// is judged on every row.
    static ALIASES: std::cell::RefCell<std::collections::HashMap<String, Option<pg_sys::Oid>>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

unsafe fn builtin_named(symbol: &str) -> Option<pg_sys::Oid> {
    if let Some(b) = ALIASES.with(|m| m.borrow().get(symbol).copied()) {
        return b;
    }
    let b = std::ffi::CString::new(symbol)
        .ok()
        .map(|c| pg_sys::fmgr_internal_function(c.as_ptr()))
        .filter(|b| *b != pg_sys::InvalidOid);
    ALIASES.with(|m| m.borrow_mut().insert(symbol.to_string(), b));
    b
}

/// pg_type.dat: event_trigger. Fixed since PostgreSQL 9.3.
const EVENT_TRIGGER_TYPE: u32 = 3838;

/// Whether a function returns event_trigger: only a superuser creates an event trigger.
unsafe fn returns_event_trigger(oid: pg_sys::Oid) -> bool {
    if oid.to_u32() < pg_sys::FirstNormalObjectId {
        return false;
    }
    let tup = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::PROCOID as _,
        pg_sys::Datum::from(oid),
    );
    if tup.is_null() {
        return false;
    }
    let form = pg_sys::heap_tuple_get_struct::<pg_sys::FormData_pg_proc>(tup);
    let r = (*form).prorettype.to_u32() == EVENT_TRIGGER_TYPE;
    pg_sys::ReleaseSysCache(tup);
    r
}

/// `schema.name()` of a function, for a refusal.
unsafe fn function_name(oid: pg_sys::Oid) -> String {
    let (schema, name) = function_identity(oid);
    format!("{schema}.{name}()")
}

/// A fast-path call: no client query is running (PostgresMain leaves debug_query_string NULL for a
/// function-call message, and sets it for every query, simple or extended), or the backend reports
/// STATE_FASTPATH. Either suffices, so the answer does not depend on track_activities.
unsafe fn fastpath_call() -> bool {
    if pg_sys::debug_query_string.is_null() {
        return true;
    }
    let be = pg_sys::MyBEEntry;
    !be.is_null() && (*be).st_state == pg_sys::BackendState::STATE_FASTPATH
}

/// (schema, name) of a function, from the syscache.
unsafe fn function_identity(oid: pg_sys::Oid) -> (String, String) {
    let tup = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::PROCOID as _,
        pg_sys::Datum::from(oid),
    );
    if tup.is_null() {
        return ("?".into(), "?".into());
    }
    let form = pg_sys::heap_tuple_get_struct::<pg_sys::FormData_pg_proc>(tup);
    let nsp = (*form).pronamespace;
    let name = CStr::from_ptr((*form).proname.data.as_ptr())
        .to_string_lossy()
        .into_owned();
    pg_sys::ReleaseSysCache(tup);
    let schema = pg_sys::get_namespace_name(nsp);
    let schema = if schema.is_null() {
        "?".into()
    } else {
        CStr::from_ptr(schema).to_string_lossy().into_owned()
    };
    (schema, name)
}

// ---------------------------------------------------------------------------------------------
// The floor outside the agent's session (the module comment).

/// The role every registered agent is a member of (register_agent grants it WITH INHERIT FALSE,
/// SET FALSE: a mark, not a grant of anything). Its OID is looked up once and forgotten whenever
/// pg_authid changes, so a mark dropped and created again is found again. Without the mark --
/// the extension not created in this cluster -- nothing here applies.
static mut AGENTS_MARK: pg_sys::Oid = pg_sys::InvalidOid;
static mut AGENTS_MARK_KNOWN: bool = false;

unsafe fn agents_mark() -> pg_sys::Oid {
    if !AGENTS_MARK_KNOWN {
        AGENTS_MARK = pg_sys::get_role_oid(c"agent_gate_agents".as_ptr(), true);
        AGENTS_MARK_KNOWN = true;
    }
    AGENTS_MARK
}

#[pg_guard]
unsafe extern "C-unwind" fn mark_changed(
    _arg: pg_sys::Datum,
    _cacheid: std::os::raw::c_int,
    _hashvalue: u32,
) {
    AGENTS_MARK_KNOWN = false;
}

/// Is this role a registered agent? A membership PostgreSQL already caches per backend.
unsafe fn is_agent_role(role: pg_sys::Oid) -> bool {
    let mark = agents_mark();
    mark != pg_sys::InvalidOid && role != mark && pg_sys::is_member_of_role_nosuper(role, mark)
}

unsafe fn proc_owner(oid: pg_sys::Oid) -> Option<pg_sys::Oid> {
    let tup = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::PROCOID as _,
        pg_sys::Datum::from(oid),
    );
    if tup.is_null() {
        return None;
    }
    let owner = (*pg_sys::heap_tuple_get_struct::<pg_sys::FormData_pg_proc>(tup)).proowner;
    pg_sys::ReleaseSysCache(tup);
    Some(owner)
}

fn outside_refuse(what: String) -> ! {
    ErrorReport::new(
        PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
        format!(
            "pg_agent_gate: {what} would run with an agent's rights outside the agent's session"
        ),
        "pg_agent_gate",
    )
    .set_detail(
        "PostgreSQL runs maintenance, views, rules, triggers and SECURITY DEFINER functions as \
         their owner; an agent's rights are used only through a proposal",
    )
    .report(PgLogLevel::ERROR);
    unreachable!()
}

/// ExecutorCheckPerms_hook: outside an agent's session, nothing writes with an agent's rights --
/// a view's or a rule's owner (checkAsUser), or the current user that maintenance or a SECURITY
/// DEFINER function switched to.
#[pg_guard]
unsafe extern "C-unwind" fn agent_rights_outside(
    range_table: *mut pg_sys::List,
    perminfos: *mut pg_sys::List,
    ereport_on_violation: bool,
) -> bool {
    if let Some(prev) = PREV_CHECK_PERMS {
        if !prev(range_table, perminfos, ereport_on_violation) {
            return false;
        }
    }
    if crate::agent_is_set() || agents_mark() == pg_sys::InvalidOid || perminfos.is_null() {
        return true;
    }
    let writes = (pg_sys::ACL_INSERT | pg_sys::ACL_UPDATE | pg_sys::ACL_DELETE) as pg_sys::AclMode;
    let list = pgrx::PgList::<pg_sys::RTEPermissionInfo>::from_pg(perminfos);
    for info in list.iter_ptr() {
        if (*info).requiredPerms & writes == 0 {
            continue;
        }
        let user = if (*info).checkAsUser != pg_sys::InvalidOid {
            (*info).checkAsUser
        } else {
            pg_sys::GetUserId()
        };
        // The agent's own relations are its own business (an FK check or an ON DELETE CASCADE on
        // its tables); what is refused is a write, with its rights, to someone else's.
        if is_agent_role(user) && rel_owner((*info).relid) != Some(user) {
            if !ereport_on_violation {
                return false;
            }
            outside_refuse(format!(
                "a write to {}",
                CStr::from_ptr(pg_sys::get_rel_name((*info).relid)).to_string_lossy()
            ));
        }
    }
    true
}

unsafe fn rel_owner(relid: pg_sys::Oid) -> Option<pg_sys::Oid> {
    let tup = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::RELOID as _,
        pg_sys::Datum::from(relid),
    );
    if tup.is_null() {
        return None;
    }
    let owner = (*pg_sys::heap_tuple_get_struct::<pg_sys::FormData_pg_class>(tup)).relowner;
    pg_sys::ReleaseSysCache(tup);
    Some(owner)
}

/// What does not start with an agent's rights outside its session: a function an agent owns, and
/// the built-ins the floor stops (builtin_class) plus set_config().
unsafe fn outside_floor(oid: pg_sys::Oid) -> Option<String> {
    if oid.to_u32() >= pg_sys::FirstNormalObjectId {
        return proc_owner(oid)
            .is_some_and(|o| unsafe { is_agent_role(o) })
            .then(|| function_name(oid).to_string());
    }
    if oid == pg_sys::Oid::from(pg_sys::F_SET_CONFIG) {
        return Some(function_name(oid).to_string());
    }
    match builtin_class(oid) {
        Builtin::Plain => None,
        _ => Some(function_name(oid).to_string()),
    }
}
