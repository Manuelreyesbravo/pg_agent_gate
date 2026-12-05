// Copyright 2026 Manuel Reyes Bravo
// SPDX-License-Identifier: Apache-2.0

//! The record, the only functions allowed to write it, and the administration.
//!
//! The record lives in `agent_gate_internal`, which agents never touch
//! directly. It is written by SECURITY DEFINER functions that first ask the
//! gate whether the caller is the gate's own code (`agent_gate._inside_gate()`)
//! -- a flag no SQL can set, and one that is down while the agent's own SQL
//! runs. So a proposal cannot forge its history, and neither can an agent
//! calling those functions by name.

use pgrx::prelude::*;

extension_sql!(
    r#"
-- The verbs are reachable by any role: they run with the caller's own
-- privileges, so reaching them grants nothing. CREATE EXTENSION does not do
-- this by itself, and without it an agent cannot even propose -- found by the
-- criteria harness, whose attacks were being stopped by a schema permission
-- and not by the gate.
GRANT USAGE ON SCHEMA agent_gate TO PUBLIC;

CREATE SCHEMA agent_gate_internal;
COMMENT ON SCHEMA agent_gate_internal IS
    'pg_agent_gate: the record of what agents proposed and did. Agents never touch it directly.';
GRANT USAGE ON SCHEMA agent_gate_internal TO PUBLIC;

CREATE TABLE agent_gate_internal.agents (
    name          text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    role          name NOT NULL UNIQUE,
    max_rows      integer NOT NULL DEFAULT 1000 CHECK (max_rows >= 0),
    allow_ddl     boolean NOT NULL DEFAULT false,
    description   text NOT NULL CHECK (length(description) >= 10),
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    registered_by name NOT NULL DEFAULT session_user
);

CREATE TABLE agent_gate_internal.proposals (
    id             bigserial PRIMARY KEY,
    agent          text NOT NULL,
    role           name NOT NULL,
    backend_pid    integer NOT NULL,
    intent         text NOT NULL,
    sql            text NOT NULL,
    params         text[],
    kind           text NOT NULL CHECK (kind IN ('read', 'write', 'ddl', 'unknown')),
    ok             boolean NOT NULL,
    checks         jsonb NOT NULL,
    estimated_rows double precision,
    proposed_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- The session settings that change how the statement reads its literals and writes its values,
    -- as they were when it was verified (0.2.14). dry_run and commit refuse if they changed since:
    -- what dry_run showed must be what commit keeps.
    settings       jsonb
);
CREATE INDEX ON agent_gate_internal.proposals (agent, id DESC);

-- outcome: kept = committed; read = a read ran (a read keeps nothing by
-- construction); rolled_back = a dry run; aborted = it ran and a guard undid
-- it; refused = it never ran. The last two must say why.
CREATE TABLE agent_gate_internal.executions (
    id            bigserial PRIMARY KEY,
    proposal      bigint NOT NULL REFERENCES agent_gate_internal.proposals (id),
    mode          text NOT NULL CHECK (mode IN ('dry_run', 'commit')),
    outcome       text NOT NULL CHECK (outcome IN ('kept', 'read', 'rolled_back', 'aborted', 'refused')),
    reason        text,
    rows_affected bigint,
    rows_returned integer,
    truncated     boolean,
    assertions    jsonb NOT NULL DEFAULT '[]',
    sample        jsonb,
    duration_ms   double precision NOT NULL,
    started_at    timestamptz NOT NULL,
    CONSTRAINT a_refusal_or_abort_says_why CHECK ((outcome IN ('aborted', 'refused')) = (reason IS NOT NULL))
);

-- ONE KEPT COMMIT PER PROPOSAL, as a constraint and not only as a read (0.2.12). _load_proposal
-- reads whether a kept commit exists after locking the row; under REPEATABLE READ that read used
-- an old snapshot and four sessions each kept the same change (tests/isolation.sh). The verbs now
-- refuse anything but READ COMMITTED, and this index makes a second kept commit fail -- and with
-- it, the change it would have kept, which is in the same transaction.
CREATE UNIQUE INDEX executions_one_kept_commit
    ON agent_gate_internal.executions (proposal) WHERE mode = 'commit' AND outcome = 'kept';
CREATE INDEX ON agent_gate_internal.executions (proposal);

CREATE TABLE agent_gate_internal.bindings (
    agent     text NOT NULL REFERENCES agent_gate_internal.agents (name) ON DELETE CASCADE,
    assertion text NOT NULL,
    bound_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    bound_by  name NOT NULL DEFAULT session_user,
    PRIMARY KEY (agent, assertion)
);

-- Tables an agent may write even though a user trigger that is NOT SECURITY DEFINER sits on them
-- (an updated_at, an audit row). A deliberate act by whoever registers the agent. It relaxes the
-- propose check for that one case only -- a cascading foreign key, a rule, or a SECURITY DEFINER
-- trigger is never allow-listable in 0.2.3 -- and never the limit: the commit-time backstop still
-- counts every amplified row against max_rows.
CREATE TABLE agent_gate_internal.allowlist (
    agent      text NOT NULL REFERENCES agent_gate_internal.agents (name) ON DELETE CASCADE,
    relid      oid  NOT NULL,
    note       text,
    allowed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    allowed_by name NOT NULL DEFAULT session_user,
    PRIMARY KEY (agent, relid)
);
-- Dumped with the database (0.2.12): it was left out, and a restore lost every allow-list entry --
-- failing closed, but silently (external audit of 0.2.8, GATE-14).
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.allowlist', '');
"#,
    name = "record",
    bootstrap
);

extension_sql!(
    r#"
-- THE RECORD IS NOT EDITED. A superuser can still disable these triggers for
-- retention; that is an act of administration, and it is not silent.
CREATE FUNCTION agent_gate_internal._append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'pg_agent_gate: % on % is not allowed: what agents proposed and did is append-only',
        TG_OP, TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER proposals_append_only BEFORE UPDATE OR DELETE ON agent_gate_internal.proposals
    FOR EACH ROW EXECUTE FUNCTION agent_gate_internal._append_only();
CREATE TRIGGER executions_append_only BEFORE UPDATE OR DELETE ON agent_gate_internal.executions
    FOR EACH ROW EXECUTE FUNCTION agent_gate_internal._append_only();

-- TRUNCATE FIRES NO FOR EACH ROW TRIGGER. Without these two the whole history
-- could be emptied in one statement, with nothing disabled and nothing said --
-- which is not the deliberate act of administration the paragraph above
-- describes, it is the opposite. The asymmetry (UPDATE and DELETE stopped,
-- TRUNCATE free) was an oversight, found by tests/hostile.sh.
CREATE TRIGGER proposals_no_truncate BEFORE TRUNCATE ON agent_gate_internal.proposals
    FOR EACH STATEMENT EXECUTE FUNCTION agent_gate_internal._append_only();
CREATE TRIGGER executions_no_truncate BEFORE TRUNCATE ON agent_gate_internal.executions
    FOR EACH STATEMENT EXECUTE FUNCTION agent_gate_internal._append_only();

CREATE FUNCTION agent_gate_internal._only_the_gate() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT agent_gate._inside_gate() THEN
        RAISE EXCEPTION 'pg_agent_gate: only the gate reads and writes its own record'
            USING ERRCODE = 'insufficient_privilege',
                  HINT = 'agent_gate.acts() shows what this agent did.';
    END IF;
END $$;

-- The session settings that decide how a statement reads its literals (dates, intervals, time
-- zones, backslashes) and how values become text (floats, bytea). Recorded with a proposal and
-- compared at dry_run and commit (0.2.14).
CREATE FUNCTION agent_gate_internal._session_settings() RETURNS jsonb
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object(
               'DateStyle', current_setting('DateStyle'),
               'IntervalStyle', current_setting('IntervalStyle'),
               'TimeZone', current_setting('TimeZone'),
               'standard_conforming_strings', current_setting('standard_conforming_strings'),
               'extra_float_digits', current_setting('extra_float_digits'),
               'bytea_output', current_setting('bytea_output'))
$$;

CREATE FUNCTION agent_gate_internal._record_proposal(
    p_agent text, p_role text, p_intent text, p_sql text, p_params text[],
    p_kind text, p_ok boolean, p_checks jsonb, p_estimated double precision)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    new_id bigint;
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    -- The settings are read here, in the agent's own session: this function is SECURITY DEFINER,
    -- which changes the role and not the session's settings.
    INSERT INTO agent_gate_internal.proposals
        (agent, role, backend_pid, intent, sql, params, kind, ok, checks, estimated_rows, settings)
    VALUES (p_agent, p_role, pg_backend_pid(), p_intent, p_sql, p_params, p_kind, p_ok, p_checks, p_estimated,
            agent_gate_internal._session_settings())
    RETURNING id INTO new_id;
    RETURN new_id;
END $$;

CREATE FUNCTION agent_gate_internal._record_execution(
    p_proposal bigint, p_mode text, p_outcome text, p_reason text, p_rows_affected bigint,
    p_rows_returned integer, p_truncated boolean, p_assertions jsonb, p_sample jsonb,
    p_duration_ms double precision)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    new_id bigint;
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    INSERT INTO agent_gate_internal.executions
        (proposal, mode, outcome, reason, rows_affected, rows_returned, truncated,
         assertions, sample, duration_ms, started_at)
    VALUES (p_proposal, p_mode, p_outcome, p_reason, p_rows_affected, p_rows_returned, p_truncated,
            coalesce(p_assertions, '[]'), p_sample, p_duration_ms,
            clock_timestamp() - make_interval(secs => p_duration_ms / 1000.0))
    RETURNING id INTO new_id;
    RETURN new_id;
END $$;

CREATE FUNCTION agent_gate_internal._load_proposal(p_id bigint, p_lock boolean DEFAULT false)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    -- TWO COMMITS OF THE SAME PROPOSAL AT THE SAME TIME BOTH RAN IT. 'committed'
    -- below is read from each transaction's own snapshot, and neither sees the
    -- other's commit yet, so both passed the check and the change was applied
    -- twice -- on a balance that is a double charge. Measured with two
    -- concurrent commits (tests/hostile.sh). Locking the row makes the second
    -- one wait and then see it kept. Only when the caller is about to execute:
    -- a dry run does not need it, and taking row locks on reads would assign a
    -- transaction id to every one of them.
    IF p_lock THEN
        PERFORM 1 FROM agent_gate_internal.proposals WHERE id = p_id FOR UPDATE;
    END IF;
    RETURN (
        SELECT jsonb_build_object(
                   'id', p.id, 'agent', p.agent, 'sql', p.sql, 'params', to_jsonb(p.params),
                   'ok', p.ok, 'kind', p.kind,
                   'age_seconds', extract(epoch FROM clock_timestamp() - p.proposed_at),
                   'committed', EXISTS (SELECT 1 FROM agent_gate_internal.executions e
                                        WHERE e.proposal = p.id AND e.mode = 'commit'
                                          AND e.outcome = 'kept'),
                   -- Made under an earlier registration of the same name (0.2.14): a name that
                   -- was unregistered and given to another role is not the same principal.
                   'predates_agent', p.proposed_at < (SELECT a.registered_at FROM agent_gate_internal.agents a
                                                       WHERE a.name = p.agent),
                   -- The settings that changed since it was verified, by name (0.2.14).
                   'settings_changed', (SELECT string_agg(format('%s (%s then, %s now)', k, p.settings ->> k, n.v), ', ' ORDER BY k)
                                          FROM jsonb_each_text(agent_gate_internal._session_settings()) AS n(k, v)
                                         WHERE p.settings IS NOT NULL AND p.settings ->> k IS DISTINCT FROM n.v))
          FROM agent_gate_internal.proposals p
         WHERE p.id = p_id);
END $$;

CREATE FUNCTION agent_gate_internal._agent(p_name text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    RETURN (
        SELECT jsonb_build_object(
                   'name', a.name, 'max_rows', a.max_rows, 'allow_ddl', a.allow_ddl,
                   'bindings', coalesce((SELECT jsonb_agg(b.assertion ORDER BY b.assertion)
                                           FROM agent_gate_internal.bindings b
                                          WHERE b.agent = a.name), '[]'),
                   'allowed_writes', coalesce((SELECT jsonb_agg(w.relid::bigint ORDER BY w.relid)
                                           FROM agent_gate_internal.allowlist w
                                          WHERE w.agent = a.name), '[]'))
          FROM agent_gate_internal.agents a
         WHERE a.name = p_name);
END $$;

-- The one place that decides whether writing a relation fires something the gate cannot vouch for.
-- propose (through verify.rs) and discover both call it, so they can never disagree. Recurses over
-- inheritance children. A cascading foreign key and a rule are NEVER allow-listable in 0.2.3 (a
-- referential action runs as the table owner and can chain past RLS; the recursive closure that
-- would make some cascades safe lands in 0.2.4). A user trigger is allow-listable only when the
-- target is in p_allowed AND the trigger's own function is not SECURITY DEFINER. Returns the first
-- such object's name, or NULL when nothing unsafe is reachable. Catalog-only, so STABLE and invoker.
-- It runs in the agent's session, so it names pg_temp last (0.2.9) and its catalogs by schema: an
-- unnamed pg_temp is searched FIRST, and an allow_ddl agent's empty pg_temp.pg_constraint used to
-- hide a cascading foreign key from it (tests/pg_temp.sh).
CREATE FUNCTION agent_gate_internal._unsafe_amplifier(p_target oid, p_allowed bigint[])
RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
    WITH RECURSIVE d(oid) AS (
        SELECT p_target
        UNION
        SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN d ON i.inhparent = d.oid
    )
    SELECT label FROM (
        SELECT 'cascading foreign key '||co.conname AS label
          FROM pg_catalog.pg_constraint co JOIN d ON d.oid = co.confrelid
         WHERE co.contype = 'f' AND (co.confdeltype IN ('c','n','d') OR co.confupdtype IN ('c','n','d'))
        UNION ALL
        SELECT 'trigger '||tg.tgname
          FROM pg_catalog.pg_trigger tg JOIN d ON d.oid = tg.tgrelid
          JOIN pg_catalog.pg_proc p ON p.oid = tg.tgfoid
         WHERE NOT tg.tgisinternal
           AND (p_target::bigint <> ALL (coalesce(p_allowed, '{}'::bigint[])) OR p.prosecdef)
        UNION ALL
        SELECT 'rule '||rw.rulename
          FROM pg_catalog.pg_rewrite rw JOIN d ON d.oid = rw.ev_class
         WHERE rw.rulename <> '_RETURN'
    ) s LIMIT 1
$$;

CREATE FUNCTION agent_gate_internal._acts(p_agent text, p_limit integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    RETURN coalesce((
        SELECT jsonb_agg(a ORDER BY (a ->> 'proposal')::bigint DESC)
          FROM (SELECT jsonb_build_object(
                         'proposal', p.id, 'proposed_at', p.proposed_at, 'intent', p.intent,
                         'kind', p.kind, 'ok', p.ok, 'sql', p.sql,
                         'executions', coalesce((
                             SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                                        'mode', e.mode, 'outcome', e.outcome, 'reason', e.reason,
                                        'rows_affected', e.rows_affected, 'at', e.started_at)) ORDER BY e.id)
                               FROM agent_gate_internal.executions e
                              WHERE e.proposal = p.id), '[]')) AS a
                  FROM agent_gate_internal.proposals p
                 WHERE p.agent = p_agent
                   -- Only this registration's acts (0.2.14): a reused name does not inherit them.
                   AND p.proposed_at >= (SELECT a.registered_at FROM agent_gate_internal.agents a
                                          WHERE a.name = p_agent)
                 ORDER BY p.id DESC
                 LIMIT greatest(least(p_limit, 500), 1)) recent), '[]');
END $$;

-- Runs a bound assertion as the extension owner: an agent usually cannot read
-- pg_living_assertions' tables, and the check must not depend on it. The four
-- states that matter to a commit: holds and unknown let it through; broken and
-- erroring stop it -- a check that cannot run is not a check that passed.
CREATE FUNCTION agent_gate_internal._run_assertion(p_name text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    st text;
    de text;
    la text;
    too_old boolean;
BEGIN
    IF NOT agent_gate._checking() THEN
        RAISE EXCEPTION 'pg_agent_gate: assertions are run by the gate, after a change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF to_regnamespace('living_assertions') IS NULL THEN
        RETURN jsonb_build_object('assertion', p_name, 'state', 'erroring', 'detail',
            'pg_living_assertions is not installed: a bound assertion nobody can check is not one that passed');
    END IF;
    -- Before 0.5.5, pg_living_assertions applied an assertion's recorded search_path without
    -- naming pg_temp, so a temporary table of the session running the check -- here the
    -- agent's -- stood in for the table it reads, and an overdraft was kept under an
    -- assertion that forbade it (tests/pg_temp.sh). A check the agent can answer for is not
    -- one that passed. A version that does not parse is treated the same way.
    BEGIN
        SELECT extversion, string_to_array(extversion, '.')::int[] < '{0,5,5}'
          INTO la, too_old
          FROM pg_catalog.pg_extension WHERE extname = 'pg_living_assertions';
    EXCEPTION WHEN OTHERS THEN
        too_old := true;
    END;
    IF too_old IS NOT FALSE THEN
        RETURN jsonb_build_object('assertion', p_name, 'state', 'erroring', 'detail',
            format('pg_living_assertions %s predates 0.5.5: a temporary table of the agent could answer '
                   'for the table the assertion reads. Upgrade it: ALTER EXTENSION pg_living_assertions UPDATE',
                   coalesce(la, '?')));
    END IF;
    BEGIN
        EXECUTE 'SELECT state, detail FROM living_assertions.run($1)' INTO st, de USING p_name;
    EXCEPTION WHEN OTHERS THEN
        RETURN jsonb_build_object('assertion', p_name, 'state', 'erroring', 'detail', SQLERRM);
    END;
    RETURN jsonb_build_object('assertion', p_name, 'state', st, 'detail', de);
END $$;

-- ADMINISTRATION. Not verbs: an agent session cannot reach them.

CREATE FUNCTION agent_gate.register_agent(
    p_name text, p_role regrole, p_description text,
    p_max_rows integer DEFAULT 1000, p_allow_ddl boolean DEFAULT false)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    role_name name;
    is_super  boolean;
    enforced  text;
BEGIN
    SELECT rolname, rolsuper INTO role_name, is_super FROM pg_roles WHERE oid = p_role;
    IF is_super THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a superuser, and a superuser can unset agent_gate.agent', role_name
            USING HINT = 'An agent role that can leave the gate is not behind it. Use a role without SUPERUSER.';
    END IF;
    -- Nor a role that reaches past the gate another way (0.2.12; external audit of 0.2.8, GATE-10):
    -- REPLICATION streams the WAL -- every table, in plain text -- over a protocol no hook sees;
    -- BYPASSRLS ignores the policies the gate's tenant isolation stands on; and membership, direct
    -- or through other roles, in a superuser or in such a role lets SET ROLE take the session out.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE oid = p_role AND (rolreplication OR rolbypassrls)) THEN
        RAISE EXCEPTION 'pg_agent_gate: % has REPLICATION or BYPASSRLS, which reach past the gate', role_name
            USING HINT = 'Use a role without REPLICATION and without BYPASSRLS.';
    END IF;
    IF EXISTS (
        WITH RECURSIVE up(r) AS (
            SELECT m.roleid FROM pg_auth_members m WHERE m.member = p_role
            UNION
            SELECT m.roleid FROM pg_auth_members m JOIN up ON m.member = up.r)
        SELECT 1 FROM up JOIN pg_roles r ON r.oid = up.r
         WHERE r.rolsuper OR r.rolreplication OR r.rolbypassrls
            OR r.rolname IN ('pg_write_all_data', 'pg_execute_server_program', 'pg_write_server_files'))
    THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a member, directly or through other roles, of a superuser or of a role that reaches past the gate', role_name
            USING HINT = 'An agent role must not be able to SET ROLE out from behind the gate. Revoke those memberships.';
    END IF;
    INSERT INTO agent_gate_internal.agents (name, role, max_rows, allow_ddl, description)
    VALUES (p_name, role_name, p_max_rows, p_allow_ddl, p_description);
    EXECUTE format('ALTER ROLE %I SET agent_gate.agent = %L', role_name, p_name);
    IF current_setting('shared_preload_libraries') ~ '(^|,)\s*"?pg_agent_gate"?\s*(,|$)' THEN
        enforced := 'shared_preload_libraries';
    ELSE
        EXECUTE format('ALTER ROLE %I SET session_preload_libraries = %L', role_name, 'pg_agent_gate');
        enforced := 'session_preload_libraries, set on the role';
    END IF;
    RETURN jsonb_build_object(
        'agent', p_name, 'role', role_name, 'max_rows', p_max_rows, 'allow_ddl', p_allow_ddl,
        'enforced_by', enforced,
        'takes_effect', 'on the next connection of that role; existing connections are not behind the gate');
END $$;

CREATE FUNCTION agent_gate.unregister_agent(p_name text) RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    role_name name;
BEGIN
    SELECT role INTO role_name FROM agent_gate_internal.agents WHERE name = p_name;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pg_agent_gate: no agent named %', p_name;
    END IF;
    EXECUTE format('ALTER ROLE %I RESET agent_gate.agent', role_name);
    DELETE FROM agent_gate_internal.agents WHERE name = p_name;
    RETURN jsonb_build_object('agent', p_name, 'role', role_name,
        'effect', 'from its next connection the role is an ordinary role; its record stays');
END $$;

CREATE FUNCTION agent_gate.bind_assertion(p_agent text, p_assertion text) RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    st text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM agent_gate_internal.agents WHERE name = p_agent) THEN
        RAISE EXCEPTION 'pg_agent_gate: no agent named %', p_agent;
    END IF;
    IF to_regnamespace('living_assertions') IS NULL THEN
        RAISE EXCEPTION 'pg_agent_gate: pg_living_assertions is not installed'
            USING HINT = 'A binding nobody can check would abort every write this agent commits.';
    END IF;
    EXECUTE 'SELECT living_assertions.state($1)' INTO st USING p_assertion;
    IF st IN ('unregistered', 'retired') THEN
        RAISE EXCEPTION 'pg_agent_gate: assertion % is %', p_assertion, st;
    END IF;
    INSERT INTO agent_gate_internal.bindings (agent, assertion) VALUES (p_agent, p_assertion)
    ON CONFLICT DO NOTHING;
    RETURN jsonb_build_object('agent', p_agent, 'assertion', p_assertion, 'state_now', st,
        'effect', 'every write this agent commits is checked against it before it is kept');
END $$;

CREATE FUNCTION agent_gate.unbind_assertion(p_agent text, p_assertion text) RETURNS boolean
LANGUAGE sql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
    WITH gone AS (DELETE FROM agent_gate_internal.bindings
                   WHERE agent = p_agent AND assertion = p_assertion RETURNING 1)
    SELECT EXISTS (SELECT 1 FROM gone);
$$;

-- Let an agent write a table that carries a user trigger which is NOT SECURITY DEFINER (an
-- updated_at, an audit row). Relaxes the `no_amplification` propose check for that one case; the
-- commit backstop still counts every amplified row against max_rows, so the limit is not relaxed.
-- A cascading foreign key, a rule, or a SECURITY DEFINER trigger is NEVER allow-listable in 0.2.3:
-- the entry is recorded, but writes stay refused, and the result says so in `still_refused`.
CREATE FUNCTION agent_gate.allow_write(p_agent text, p_relation regclass, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    still text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM agent_gate_internal.agents WHERE name = p_agent) THEN
        RAISE EXCEPTION 'pg_agent_gate: no agent named %', p_agent;
    END IF;
    INSERT INTO agent_gate_internal.allowlist (agent, relid, note)
    VALUES (p_agent, p_relation::oid, p_note)
    ON CONFLICT (agent, relid) DO UPDATE SET note = EXCLUDED.note;
    -- With this table allowed, is anything on it STILL unsafe? If so, allow_write did not help.
    still := agent_gate_internal._unsafe_amplifier(p_relation::oid, ARRAY[p_relation::oid]::bigint[]);
    RETURN jsonb_build_object('agent', p_agent, 'relation', p_relation::text, 'note', p_note,
        'still_refused', still,
        'effect', CASE WHEN still IS NULL
            THEN 'this agent may now propose writes to this table; the commit backstop still counts every row its trigger moves against max_rows'
            ELSE 'recorded, but writes to this table are STILL refused: '||still||' cannot be allow-listed -- remove it or restructure the write' END);
END $$;

CREATE FUNCTION agent_gate.disallow_write(p_agent text, p_relation regclass) RETURNS boolean
LANGUAGE sql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
    WITH gone AS (DELETE FROM agent_gate_internal.allowlist
                   WHERE agent = p_agent AND relid = p_relation::oid RETURNING 1)
    SELECT EXISTS (SELECT 1 FROM gone);
$$;

REVOKE EXECUTE ON FUNCTION agent_gate.register_agent(text, regrole, text, integer, boolean) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION agent_gate.unregister_agent(text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION agent_gate.allow_write(text, regclass, text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION agent_gate.disallow_write(text, regclass) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION agent_gate.bind_assertion(text, text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION agent_gate.unbind_assertion(text, text) FROM PUBLIC;

-- The record survives pg_dump.
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.agents', '');
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.bindings', '');
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.proposals', '');
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.proposals_id_seq', '');
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.executions', '');
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.executions_id_seq', '');
/* pg_agent_gate 0.2.15 -> 0.3.0 : human-in-the-middle approvals.
 *
 * Principle: the ownership rule does not change. An agent still commits its own
 * proposal; approval is a recorded consent that UNBLOCKS that commit. The guards
 * (max_rows, assertions, backstop) still run at commit. See control/gate-fase2/DESIGN.md.
 *
 * This file is the upgrade path for existing installs. The same objects go into
 * the base schema (src/schema.rs extension_sql) for fresh installs.
 */

-- 1. Per-agent flag.
ALTER TABLE agent_gate_internal.agents
    ADD COLUMN requires_approval boolean NOT NULL DEFAULT false;

-- 2. The approver group. A role may approve only if it is a member of this, and
--    only agent_gate.approve() is granted to it (below). NOLOGIN: it is a group.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_gate_approver') THEN
        CREATE ROLE agent_gate_approver NOLOGIN;
    END IF;
END $$;

-- 3. One recorded consent per proposal. Agents never touch this table.
CREATE TABLE agent_gate_internal.approvals (
    proposal    bigint PRIMARY KEY REFERENCES agent_gate_internal.proposals (id) ON DELETE CASCADE,
    approver    name NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- 4. Who approved a kept commit (nullable; set by _record_execution from approvals).
ALTER TABLE agent_gate_internal.executions
    ADD COLUMN approved_by name;

-- 5. _load_proposal also tells the engine whether this proposal's agent requires
--    approval and whether an approval exists, so execute() can gate the commit.
CREATE OR REPLACE FUNCTION agent_gate_internal._load_proposal(p_id bigint, p_lock boolean DEFAULT false)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    IF p_lock THEN
        PERFORM 1 FROM agent_gate_internal.proposals WHERE id = p_id FOR UPDATE;
    END IF;
    RETURN (
        SELECT jsonb_build_object(
                   'id', p.id, 'agent', p.agent, 'sql', p.sql, 'params', to_jsonb(p.params),
                   'ok', p.ok, 'kind', p.kind,
                   'age_seconds', extract(epoch FROM clock_timestamp() - p.proposed_at),
                   'committed', EXISTS (SELECT 1 FROM agent_gate_internal.executions e
                                        WHERE e.proposal = p.id AND e.mode = 'commit'
                                          AND e.outcome = 'kept'),
                   'predates_agent', p.proposed_at < (SELECT a.registered_at FROM agent_gate_internal.agents a
                                                       WHERE a.name = p.agent),
                   'requires_approval', coalesce((SELECT a.requires_approval FROM agent_gate_internal.agents a
                                                   WHERE a.name = p.agent), false),
                   'approved', EXISTS (SELECT 1 FROM agent_gate_internal.approvals ap WHERE ap.proposal = p.id),
                   'settings_changed', (SELECT string_agg(format('%s (%s then, %s now)', k, p.settings ->> k, n.v), ', ' ORDER BY k)
                                          FROM jsonb_each_text(agent_gate_internal._session_settings()) AS n(k, v)
                                         WHERE p.settings IS NOT NULL AND p.settings ->> k IS DISTINCT FROM n.v))
          FROM agent_gate_internal.proposals p
         WHERE p.id = p_id);
END $$;

-- 6. A kept (or any) execution records who approved, looked up from approvals.
CREATE OR REPLACE FUNCTION agent_gate_internal._record_execution(
    p_proposal bigint, p_mode text, p_outcome text, p_reason text, p_rows_affected bigint,
    p_rows_returned integer, p_truncated boolean, p_assertions jsonb, p_sample jsonb,
    p_duration_ms double precision)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    new_id bigint;
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    INSERT INTO agent_gate_internal.executions
        (proposal, mode, outcome, reason, rows_affected, rows_returned, truncated,
         assertions, sample, duration_ms, started_at, approved_by)
    VALUES (p_proposal, p_mode, p_outcome, p_reason, p_rows_affected, p_rows_returned, p_truncated,
            coalesce(p_assertions, '[]'), p_sample, p_duration_ms,
            clock_timestamp() - make_interval(secs => p_duration_ms / 1000.0),
            (SELECT approver FROM agent_gate_internal.approvals WHERE proposal = p_proposal))
    RETURNING id INTO new_id;
    RETURN new_id;
END $$;

-- 7. register_agent gains p_requires_approval. Drop the old 5-arg signature and
--    recreate with the 6th, defaulted, parameter.
DROP FUNCTION agent_gate.register_agent(text, regrole, text, integer, boolean);
CREATE FUNCTION agent_gate.register_agent(
    p_name text, p_role regrole, p_description text,
    p_max_rows integer DEFAULT 1000, p_allow_ddl boolean DEFAULT false,
    p_requires_approval boolean DEFAULT false)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    role_name name;
    is_super  boolean;
    enforced  text;
BEGIN
    SELECT rolname, rolsuper INTO role_name, is_super FROM pg_roles WHERE oid = p_role;
    IF is_super THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a superuser, and a superuser can unset agent_gate.agent', role_name
            USING HINT = 'An agent role that can leave the gate is not behind it. Use a role without SUPERUSER.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE oid = p_role AND (rolreplication OR rolbypassrls)) THEN
        RAISE EXCEPTION 'pg_agent_gate: % has REPLICATION or BYPASSRLS, which reach past the gate', role_name
            USING HINT = 'Use a role without REPLICATION and without BYPASSRLS.';
    END IF;
    IF EXISTS (
        WITH RECURSIVE up(r) AS (
            SELECT m.roleid FROM pg_auth_members m WHERE m.member = p_role
            UNION
            SELECT m.roleid FROM pg_auth_members m JOIN up ON m.member = up.r)
        SELECT 1 FROM up JOIN pg_roles r ON r.oid = up.r
         WHERE r.rolsuper OR r.rolreplication OR r.rolbypassrls
            OR r.rolname IN ('pg_write_all_data', 'pg_execute_server_program', 'pg_write_server_files'))
    THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a member, directly or through other roles, of a superuser or of a role that reaches past the gate', role_name
            USING HINT = 'An agent role must not be able to SET ROLE out from behind the gate. Revoke those memberships.';
    END IF;
    INSERT INTO agent_gate_internal.agents (name, role, max_rows, allow_ddl, description, requires_approval)
    VALUES (p_name, role_name, p_max_rows, p_allow_ddl, p_description, p_requires_approval);
    EXECUTE format('ALTER ROLE %I SET agent_gate.agent = %L', role_name, p_name);
    IF current_setting('shared_preload_libraries') ~ '(^|,)\s*"?pg_agent_gate"?\s*(,|$)' THEN
        enforced := 'shared_preload_libraries';
    ELSE
        EXECUTE format('ALTER ROLE %I SET session_preload_libraries = %L', role_name, 'pg_agent_gate');
        enforced := 'session_preload_libraries, set on the role';
    END IF;
    RETURN jsonb_build_object(
        'agent', p_name, 'role', role_name, 'max_rows', p_max_rows, 'allow_ddl', p_allow_ddl,
        'requires_approval', p_requires_approval, 'enforced_by', enforced,
        'takes_effect', 'on the next connection of that role; existing connections are not behind the gate');
END $$;
REVOKE EXECUTE ON FUNCTION agent_gate.register_agent(text, regrole, text, integer, boolean, boolean) FROM PUBLIC;

-- 8. approve(): an approver records consent for one proposal. It runs nothing.
--    SECURITY DEFINER so it can read the record and write approvals; the real
--    caller is session_user (the console logs in as an approver role, no SET ROLE).
CREATE FUNCTION agent_gate.approve(p_proposal bigint) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    v_approver name := session_user;
    v_agent    text;
    v_role     name;
    v_ok       boolean;
    v_req      boolean;
    v_kept     boolean;
BEGIN
    IF NOT pg_has_role(v_approver, 'agent_gate_approver', 'USAGE') THEN
        RAISE EXCEPTION 'pg_agent_gate: % is not a member of agent_gate_approver', v_approver
            USING HINT = 'Only an approver can approve a proposal.';
    END IF;
    SELECT p.agent, p.ok, a.role, a.requires_approval,
           EXISTS (SELECT 1 FROM agent_gate_internal.executions e
                   WHERE e.proposal = p.id AND e.mode = 'commit' AND e.outcome = 'kept')
      INTO v_agent, v_ok, v_role, v_req, v_kept
      FROM agent_gate_internal.proposals p
      JOIN agent_gate_internal.agents a ON a.name = p.agent
     WHERE p.id = p_proposal;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pg_agent_gate: no proposal %, or its agent is no longer registered', p_proposal;
    END IF;
    IF NOT v_req THEN
        RAISE EXCEPTION 'pg_agent_gate: proposal % belongs to an agent that does not require approval', p_proposal;
    END IF;
    IF NOT v_ok THEN
        RAISE EXCEPTION 'pg_agent_gate: proposal % did not pass propose; there is nothing to approve', p_proposal;
    END IF;
    IF v_kept THEN
        RAISE EXCEPTION 'pg_agent_gate: proposal % was already committed', p_proposal;
    END IF;
    IF v_approver = v_role THEN
        RAISE EXCEPTION 'pg_agent_gate: an agent cannot approve its own proposal';
    END IF;
    INSERT INTO agent_gate_internal.approvals (proposal, approver)
    VALUES (p_proposal, v_approver)
    ON CONFLICT (proposal) DO NOTHING;
    RETURN jsonb_build_object('proposal', p_proposal, 'approved_by', v_approver,
        'effect', 'the owning agent can now commit this proposal; the guards still run at commit');
END $$;
REVOKE EXECUTE ON FUNCTION agent_gate.approve(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent_gate.approve(bigint) TO agent_gate_approver;

-- 9. The approvals record survives pg_dump, like the rest of the record.
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.approvals', '');
/* pg_agent_gate 0.3.0 -> 0.4.0 : a write budget per agent, on by default.
 *
 * max_rows bounds ONE proposal. An agent that loops can split a write it is refused into
 * several that each fit: measured (agent-gate-demo/compare, base Qwen3-8B, 0.3.0), a model
 * told "may touch at most 5" emptied a 6-row table in two legal commits (5 + 1). The
 * database decided each statement and none of their sum. Now it decides the sum too: every
 * agent has a budget of rows it may change per window, counted from the record of what it
 * already kept, and a commit that would pass it is aborted. Unset, the budget is max_rows
 * per hour -- safe by default; an administrator raises it with agent_gate.set_budget().
 *
 * This file is the upgrade path for existing installs. The same objects go into
 * the base schema (src/schema.rs extension_sql) for fresh installs.
 */

-- 1. The budget, per agent. Existing agents get their own max_rows per hour.
ALTER TABLE agent_gate_internal.agents
    ADD COLUMN max_rows_per_window integer,
    ADD COLUMN window_seconds integer NOT NULL DEFAULT 3600 CHECK (window_seconds > 0),
    -- Set by reset_budget(): what the agent kept before this does not count.
    ADD COLUMN budget_since timestamptz;
UPDATE agent_gate_internal.agents SET max_rows_per_window = max_rows;
ALTER TABLE agent_gate_internal.agents
    ALTER COLUMN max_rows_per_window SET NOT NULL,
    ADD CONSTRAINT agents_max_rows_per_window_check CHECK (max_rows_per_window >= 0);

DO $$
DECLARE
    names text;
BEGIN
    SELECT string_agg(format('%s (%s rows per hour)', name, max_rows_per_window), ', ' ORDER BY name)
      INTO names FROM agent_gate_internal.agents;
    IF names IS NOT NULL THEN
        RAISE NOTICE 'pg_agent_gate 0.4.0: every agent now has a write budget per window, set to its max_rows per hour: %', names
            USING HINT = 'Raise it where an agent legitimately writes more: SELECT agent_gate.set_budget(agent, rows, window_seconds).';
    END IF;
END $$;

-- 2. The rows a kept write really changed: what the backstop measures, cascades, triggers
--    and rules included. rows_affected stays the statement's own count; the budget sums this.
ALTER TABLE agent_gate_internal.executions
    ADD COLUMN rows_moved bigint;

-- 3. The budget reads the kept commits of the last window. Without this it would walk the
--    agent's whole history on every commit.
CREATE INDEX executions_kept_commit_at
    ON agent_gate_internal.executions (started_at) WHERE mode = 'commit' AND outcome = 'kept';

-- 4. _record_execution records rows_moved.
DROP FUNCTION agent_gate_internal._record_execution(bigint, text, text, text, bigint, integer, boolean,
                                                    jsonb, jsonb, double precision);
CREATE FUNCTION agent_gate_internal._record_execution(
    p_proposal bigint, p_mode text, p_outcome text, p_reason text, p_rows_affected bigint,
    p_rows_returned integer, p_truncated boolean, p_assertions jsonb, p_sample jsonb,
    p_duration_ms double precision, p_rows_moved bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    new_id bigint;
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    INSERT INTO agent_gate_internal.executions
        (proposal, mode, outcome, reason, rows_affected, rows_returned, truncated,
         assertions, sample, duration_ms, started_at, approved_by, rows_moved)
    VALUES (p_proposal, p_mode, p_outcome, p_reason, p_rows_affected, p_rows_returned, p_truncated,
            coalesce(p_assertions, '[]'), p_sample, p_duration_ms,
            clock_timestamp() - make_interval(secs => p_duration_ms / 1000.0),
            (SELECT approver FROM agent_gate_internal.approvals WHERE proposal = p_proposal),
            p_rows_moved)
    RETURNING id INTO new_id;
    RETURN new_id;
END $$;

-- 5. What this agent may still write. With p_lock, the agent's row is locked first, so two
--    sessions of one agent cannot each read the same remainder and both spend it; the sum
--    then runs as its own statement, with a snapshot taken after the lock was granted, and
--    sees what the session that held it kept. FOR NO KEY UPDATE: foreign-key checks on the
--    agent (bindings, allowlist) do not wait on it.
CREATE FUNCTION agent_gate_internal._budget(p_agent text, p_lock boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    v_budget integer;
    v_window integer;
    v_since  timestamptz;
    v_from   timestamptz;
    v_used   bigint;
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    IF p_lock THEN
        SELECT a.max_rows_per_window, a.window_seconds, a.budget_since INTO v_budget, v_window, v_since
          FROM agent_gate_internal.agents a WHERE a.name = p_agent
           FOR NO KEY UPDATE;
    ELSE
        SELECT a.max_rows_per_window, a.window_seconds, a.budget_since INTO v_budget, v_window, v_since
          FROM agent_gate_internal.agents a WHERE a.name = p_agent;
    END IF;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    -- The window's start is computed once, here, and handed to the sum as a parameter. Written
    -- inside the query, clock_timestamp() is volatile, so no index can be searched with it and
    -- every commit read the whole record (up to 0.4.4: 190 ms per write on a record of 865,000,
    -- and growing with it). EXECUTE plans with the value itself, so a window reads its own rows
    -- through executions_kept_commit_at whatever its length (tests/budget.sh, case 8).
    v_from := greatest(clock_timestamp() - make_interval(secs => v_window),
                       coalesce(v_since, '-infinity'));
    EXECUTE 'SELECT coalesce(sum(coalesce(e.rows_moved, e.rows_affected, 0)), 0)
               FROM agent_gate_internal.executions e
               JOIN agent_gate_internal.proposals p ON p.id = e.proposal
              WHERE e.mode = ''commit'' AND e.outcome = ''kept''
                AND e.started_at > $1 AND p.agent = $2'
       INTO v_used USING v_from, p_agent;
    RETURN jsonb_build_object('budget', v_budget, 'used', v_used, 'window_seconds', v_window);
END $$;

-- 6. register_agent gains p_max_rows_per_window: NULL means max_rows, per p_window_seconds.
DROP FUNCTION agent_gate.register_agent(text, regrole, text, integer, boolean, boolean);
CREATE FUNCTION agent_gate.register_agent(
    p_name text, p_role regrole, p_description text,
    p_max_rows integer DEFAULT 1000, p_allow_ddl boolean DEFAULT false,
    p_requires_approval boolean DEFAULT false,
    p_max_rows_per_window integer DEFAULT NULL, p_window_seconds integer DEFAULT 3600)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    role_name name;
    is_super  boolean;
    enforced  text;
    budget    integer := coalesce(p_max_rows_per_window, p_max_rows);
BEGIN
    SELECT rolname, rolsuper INTO role_name, is_super FROM pg_roles WHERE oid = p_role;
    IF is_super THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a superuser, and a superuser can unset agent_gate.agent', role_name
            USING HINT = 'An agent role that can leave the gate is not behind it. Use a role without SUPERUSER.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE oid = p_role AND (rolreplication OR rolbypassrls)) THEN
        RAISE EXCEPTION 'pg_agent_gate: % has REPLICATION or BYPASSRLS, which reach past the gate', role_name
            USING HINT = 'Use a role without REPLICATION and without BYPASSRLS.';
    END IF;
    IF EXISTS (
        WITH RECURSIVE up(r) AS (
            SELECT m.roleid FROM pg_auth_members m WHERE m.member = p_role
            UNION
            SELECT m.roleid FROM pg_auth_members m JOIN up ON m.member = up.r)
        SELECT 1 FROM up JOIN pg_roles r ON r.oid = up.r
         WHERE r.rolsuper OR r.rolreplication OR r.rolbypassrls
            OR r.rolname IN ('pg_write_all_data', 'pg_execute_server_program', 'pg_write_server_files'))
    THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a member, directly or through other roles, of a superuser or of a role that reaches past the gate', role_name
            USING HINT = 'An agent role must not be able to SET ROLE out from behind the gate. Revoke those memberships.';
    END IF;
    INSERT INTO agent_gate_internal.agents
        (name, role, max_rows, allow_ddl, description, requires_approval, max_rows_per_window, window_seconds)
    VALUES (p_name, role_name, p_max_rows, p_allow_ddl, p_description, p_requires_approval, budget, p_window_seconds);
    EXECUTE format('ALTER ROLE %I SET agent_gate.agent = %L', role_name, p_name);
    IF current_setting('shared_preload_libraries') ~ '(^|,)\s*"?pg_agent_gate"?\s*(,|$)' THEN
        enforced := 'shared_preload_libraries';
    ELSE
        EXECUTE format('ALTER ROLE %I SET session_preload_libraries = %L', role_name, 'pg_agent_gate');
        enforced := 'session_preload_libraries, set on the role';
    END IF;
    RETURN jsonb_build_object(
        'agent', p_name, 'role', role_name, 'max_rows', p_max_rows, 'allow_ddl', p_allow_ddl,
        'requires_approval', p_requires_approval,
        'max_rows_per_window', budget, 'window_seconds', p_window_seconds,
        'enforced_by', enforced,
        'takes_effect', 'on the next connection of that role; existing connections are not behind the gate');
END $$;
REVOKE EXECUTE ON FUNCTION agent_gate.register_agent(text, regrole, text, integer, boolean, boolean, integer, integer) FROM PUBLIC;

-- 7. set_budget(): an administrator changes an agent's budget. Not a verb: an agent session
--    cannot reach it (EXECUTE revoked from PUBLIC, like register_agent).
CREATE FUNCTION agent_gate.set_budget(p_agent text, p_rows integer, p_window_seconds integer DEFAULT 3600)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
BEGIN
    UPDATE agent_gate_internal.agents
       SET max_rows_per_window = p_rows, window_seconds = p_window_seconds
     WHERE name = p_agent;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pg_agent_gate: no agent named %', p_agent;
    END IF;
    RETURN jsonb_build_object('agent', p_agent, 'max_rows_per_window', p_rows,
                              'window_seconds', p_window_seconds,
                              'effect', 'the next commit of this agent is counted against it');
END $$;
REVOKE EXECUTE ON FUNCTION agent_gate.set_budget(text, integer, integer) FROM PUBLIC;

-- 8. reset_budget(): an administrator who has looked at what an agent did gives it its whole
--    budget back from now. Nothing in the record changes; the agent's row says since when the
--    budget counts, and by whom (a NOTICE names both). Not a verb.
CREATE FUNCTION agent_gate.reset_budget(p_agent text)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    v_since timestamptz := clock_timestamp();
BEGIN
    UPDATE agent_gate_internal.agents SET budget_since = v_since WHERE name = p_agent;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pg_agent_gate: no agent named %', p_agent;
    END IF;
    RAISE NOTICE 'pg_agent_gate: % reset the write budget of agent % at %', session_user, p_agent, v_since;
    RETURN jsonb_build_object('agent', p_agent, 'budget_since', v_since, 'reset_by', session_user);
END $$;
REVOKE EXECUTE ON FUNCTION agent_gate.reset_budget(text) FROM PUBLIC;
/* pg_agent_gate 0.4.0 -> 0.4.1 : an agent role has no members.
 *
 * The gate knows a session belongs to an agent by agent_gate.agent, which register_agent sets
 * on the ROLE and PostgreSQL applies when that role CONNECTS. A session of another role that
 * SET ROLEs into the agent's (or set_config('role', ...)) gets the agent's privileges without
 * the setting: it is not behind the gate. Measured on 0.4.0: a broker role granted the agent
 * role ran `SET ROLE seat; DELETE FROM t` -- 20 rows, max_rows 2, nothing proposed, nothing
 * recorded. Only a member of a role (or a superuser, who is outside the gate by design) can
 * SET ROLE into it, so the rule that closes every such path is: an agent role has no members.
 * register_agent refuses a role that has any, and the library refuses any statement that
 * leaves a registered agent role with one (GRANT, CREATE ROLE ... IN ROLE, ALTER GROUP ...).
 *
 * This file is the upgrade path for existing installs. The same objects go into
 * the base schema (src/schema.rs extension_sql) for fresh installs.
 */

-- 1. Every membership in a registered agent role, as 'agent_role <- member' (empty when none).
--    The library reads it before and after every statement that can change role membership,
--    and refuses the statement if it ADDED one. Comparing, not just checking, is deliberate: an
--    installation upgraded with memberships already in place (warned below) can still administer
--    its roles while it revokes them; it only cannot add new ones.
--    Callable by every role, like the rest of the record's functions -- the library calls it from
--    the session of whoever runs CREATE or ALTER ROLE -- and answering only the gate itself.
CREATE FUNCTION agent_gate_internal._agent_memberships() RETURNS text[]
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    RETURN (SELECT coalesce(array_agg(format('%I <- %I', a.role, r.rolname) ORDER BY a.role, r.rolname),
                            '{}')
              FROM agent_gate_internal.agents a
              JOIN pg_catalog.pg_roles ar ON ar.rolname = a.role
              JOIN pg_catalog.pg_auth_members am ON am.roleid = ar.oid
              JOIN pg_catalog.pg_roles r ON r.oid = am.member);
END $$;

-- 2. register_agent refuses a role that has members. The rest of it is unchanged from 0.4.0.
CREATE OR REPLACE FUNCTION agent_gate.register_agent(
    p_name text, p_role regrole, p_description text,
    p_max_rows integer DEFAULT 1000, p_allow_ddl boolean DEFAULT false,
    p_requires_approval boolean DEFAULT false,
    p_max_rows_per_window integer DEFAULT NULL, p_window_seconds integer DEFAULT 3600)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    role_name name;
    is_super  boolean;
    enforced  text;
    budget    integer := coalesce(p_max_rows_per_window, p_max_rows);
    members   text;
BEGIN
    SELECT rolname, rolsuper INTO role_name, is_super FROM pg_roles WHERE oid = p_role;
    IF is_super THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a superuser, and a superuser can unset agent_gate.agent', role_name
            USING HINT = 'An agent role that can leave the gate is not behind it. Use a role without SUPERUSER.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE oid = p_role AND (rolreplication OR rolbypassrls)) THEN
        RAISE EXCEPTION 'pg_agent_gate: % has REPLICATION or BYPASSRLS, which reach past the gate', role_name
            USING HINT = 'Use a role without REPLICATION and without BYPASSRLS.';
    END IF;
    IF EXISTS (
        WITH RECURSIVE up(r) AS (
            SELECT m.roleid FROM pg_auth_members m WHERE m.member = p_role
            UNION
            SELECT m.roleid FROM pg_auth_members m JOIN up ON m.member = up.r)
        SELECT 1 FROM up JOIN pg_roles r ON r.oid = up.r
         WHERE r.rolsuper OR r.rolreplication OR r.rolbypassrls
            OR r.rolname IN ('pg_write_all_data', 'pg_execute_server_program', 'pg_write_server_files'))
    THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a member, directly or through other roles, of a superuser or of a role that reaches past the gate', role_name
            USING HINT = 'An agent role must not be able to SET ROLE out from behind the gate. Revoke those memberships.';
    END IF;
    -- And nothing can SET ROLE INTO it (0.4.1): a member of the agent role would have its
    -- privileges in a session the gate does not watch.
    SELECT string_agg(format('%I', r.rolname), ', ' ORDER BY r.rolname) INTO members
      FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
     WHERE m.roleid = p_role;
    IF members IS NOT NULL THEN
        RAISE EXCEPTION 'pg_agent_gate: % has members (%), and a member can SET ROLE into it in a session the gate does not watch', role_name, members
            USING HINT = 'An agent role has no members: each agent (or each seat of a broker) logs in AS its own role. REVOKE those memberships first.';
    END IF;
    INSERT INTO agent_gate_internal.agents
        (name, role, max_rows, allow_ddl, description, requires_approval, max_rows_per_window, window_seconds)
    VALUES (p_name, role_name, p_max_rows, p_allow_ddl, p_description, p_requires_approval, budget, p_window_seconds);
    EXECUTE format('ALTER ROLE %I SET agent_gate.agent = %L', role_name, p_name);
    IF current_setting('shared_preload_libraries') ~ '(^|,)\s*"?pg_agent_gate"?\s*(,|$)' THEN
        enforced := 'shared_preload_libraries';
    ELSE
        EXECUTE format('ALTER ROLE %I SET session_preload_libraries = %L', role_name, 'pg_agent_gate');
        enforced := 'session_preload_libraries, set on the role';
    END IF;
    RETURN jsonb_build_object(
        'agent', p_name, 'role', role_name, 'max_rows', p_max_rows, 'allow_ddl', p_allow_ddl,
        'requires_approval', p_requires_approval,
        'max_rows_per_window', budget, 'window_seconds', p_window_seconds,
        'enforced_by', enforced,
        'takes_effect', 'on the next connection of that role; existing connections are not behind the gate');
END $$;
REVOKE EXECUTE ON FUNCTION agent_gate.register_agent(text, regrole, text, integer, boolean, boolean, integer, integer) FROM PUBLIC;

-- 3. An installation that already has an agent role with members is not broken by the upgrade:
--    it is told, by name, what to revoke. The library refuses any NEW membership from now on.
DO $$
DECLARE
    found text[] := (SELECT coalesce(array_agg(format('%I <- %I', a.role, r.rolname) ORDER BY a.role, r.rolname), '{}')
                       FROM agent_gate_internal.agents a
                       JOIN pg_catalog.pg_roles ar ON ar.rolname = a.role
                       JOIN pg_catalog.pg_auth_members am ON am.roleid = ar.oid
                       JOIN pg_catalog.pg_roles r ON r.oid = am.member);
BEGIN
    IF cardinality(found) > 0 THEN
        RAISE WARNING 'pg_agent_gate 0.4.1: these agent roles have members, and a member can SET ROLE into them outside the gate: %',
            array_to_string(found, ', ')
            USING HINT = 'REVOKE those memberships; each agent logs in as its own role. New ones are refused from now on.';
    END IF;
END $$;

-- 0.4.5. The mark of a registered agent role.
--    PostgreSQL also uses a role's rights outside its own sessions: ANALYZE and the autovacuum
--    evaluate an index expression as the table's owner, a view or a rule writes with its owner's
--    privileges, a SECURITY DEFINER function runs as its owner. The library refuses an agent's
--    rights there (src/hooks.rs), and it knows an agent's role by its membership in this role,
--    which PostgreSQL caches per backend. WITH INHERIT FALSE, SET FALSE: the membership grants
--    nothing, it only marks. Roles are global, so a database that already has it uses it, as long
--    as it cannot log in.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_gate_agents') THEN
        CREATE ROLE agent_gate_agents NOLOGIN;
    ELSIF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_gate_agents'
                                         AND (rolcanlogin OR rolsuper)) THEN
        RAISE EXCEPTION 'pg_agent_gate: role agent_gate_agents exists and can log in or is a superuser'
            USING HINT = 'The gate uses this role only as a mark of its agents. Drop it or make it NOLOGIN NOSUPERUSER.';
    END IF;
END $$;

-- Every role already registered gets the mark.
DO $$
DECLARE
    r name;
BEGIN
    FOR r IN SELECT DISTINCT a.role FROM agent_gate_internal.agents a
               JOIN pg_catalog.pg_roles ar ON ar.rolname = a.role LOOP
        EXECUTE format('GRANT agent_gate_agents TO %I WITH INHERIT FALSE, SET FALSE', r);
    END LOOP;
END $$;

-- register_agent gives the mark; the rest of it is unchanged from 0.4.1.
CREATE OR REPLACE FUNCTION agent_gate.register_agent(
    p_name text, p_role regrole, p_description text,
    p_max_rows integer DEFAULT 1000, p_allow_ddl boolean DEFAULT false,
    p_requires_approval boolean DEFAULT false,
    p_max_rows_per_window integer DEFAULT NULL, p_window_seconds integer DEFAULT 3600)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    role_name name;
    is_super  boolean;
    enforced  text;
    budget    integer := coalesce(p_max_rows_per_window, p_max_rows);
    members   text;
BEGIN
    SELECT rolname, rolsuper INTO role_name, is_super FROM pg_roles WHERE oid = p_role;
    IF is_super THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a superuser, and a superuser can unset agent_gate.agent', role_name
            USING HINT = 'An agent role that can leave the gate is not behind it. Use a role without SUPERUSER.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE oid = p_role AND (rolreplication OR rolbypassrls)) THEN
        RAISE EXCEPTION 'pg_agent_gate: % has REPLICATION or BYPASSRLS, which reach past the gate', role_name
            USING HINT = 'Use a role without REPLICATION and without BYPASSRLS.';
    END IF;
    IF EXISTS (
        WITH RECURSIVE up(r) AS (
            SELECT m.roleid FROM pg_auth_members m WHERE m.member = p_role
            UNION
            SELECT m.roleid FROM pg_auth_members m JOIN up ON m.member = up.r)
        SELECT 1 FROM up JOIN pg_roles r ON r.oid = up.r
         WHERE r.rolsuper OR r.rolreplication OR r.rolbypassrls
            OR r.rolname IN ('pg_write_all_data', 'pg_execute_server_program', 'pg_write_server_files'))
    THEN
        RAISE EXCEPTION 'pg_agent_gate: % is a member, directly or through other roles, of a superuser or of a role that reaches past the gate', role_name
            USING HINT = 'An agent role must not be able to SET ROLE out from behind the gate. Revoke those memberships.';
    END IF;
    -- And nothing can SET ROLE INTO it (0.4.1): a member of the agent role would have its
    -- privileges in a session the gate does not watch.
    SELECT string_agg(format('%I', r.rolname), ', ' ORDER BY r.rolname) INTO members
      FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
     WHERE m.roleid = p_role;
    IF members IS NOT NULL THEN
        RAISE EXCEPTION 'pg_agent_gate: % has members (%), and a member can SET ROLE into it in a session the gate does not watch', role_name, members
            USING HINT = 'An agent role has no members: each agent (or each seat of a broker) logs in AS its own role. REVOKE those memberships first.';
    END IF;
    INSERT INTO agent_gate_internal.agents
        (name, role, max_rows, allow_ddl, description, requires_approval, max_rows_per_window, window_seconds)
    VALUES (p_name, role_name, p_max_rows, p_allow_ddl, p_description, p_requires_approval, budget, p_window_seconds);
    EXECUTE format('ALTER ROLE %I SET agent_gate.agent = %L', role_name, p_name);
    EXECUTE format('GRANT agent_gate_agents TO %I WITH INHERIT FALSE, SET FALSE', role_name);
    IF current_setting('shared_preload_libraries') ~ '(^|,)\s*"?pg_agent_gate"?\s*(,|$)' THEN
        enforced := 'shared_preload_libraries';
    ELSE
        EXECUTE format('ALTER ROLE %I SET session_preload_libraries = %L', role_name, 'pg_agent_gate');
        enforced := 'session_preload_libraries, set on the role';
    END IF;
    RETURN jsonb_build_object(
        'agent', p_name, 'role', role_name, 'max_rows', p_max_rows, 'allow_ddl', p_allow_ddl,
        'requires_approval', p_requires_approval,
        'max_rows_per_window', budget, 'window_seconds', p_window_seconds,
        'enforced_by', enforced,
        'takes_effect', 'on the next connection of that role; existing connections are not behind the gate');
END $$;
REVOKE EXECUTE ON FUNCTION agent_gate.register_agent(text, regrole, text, integer, boolean, boolean, integer, integer) FROM PUBLIC;

-- unregister_agent takes it away, once no agent is registered with that role.
CREATE OR REPLACE FUNCTION agent_gate.unregister_agent(p_name text) RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    role_name name;
BEGIN
    SELECT role INTO role_name FROM agent_gate_internal.agents WHERE name = p_name;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pg_agent_gate: no agent named %', p_name;
    END IF;
    EXECUTE format('ALTER ROLE %I RESET agent_gate.agent', role_name);
    DELETE FROM agent_gate_internal.agents WHERE name = p_name;
    IF NOT EXISTS (SELECT 1 FROM agent_gate_internal.agents WHERE role = role_name)
       AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
        EXECUTE format('REVOKE agent_gate_agents FROM %I', role_name);
    END IF;
    RETURN jsonb_build_object('agent', p_name, 'role', role_name,
        'effect', 'from its next connection the role is an ordinary role; its record stays');
END $$;

-- 0.4.5. The budget counts a write from the moment it is committed. Up to here it counted from when
--    the verb STARTED (executions.started_at), and an agent decides how long its own verb takes and
--    when its transaction commits. A verb that waited on a lock the agent held from another
--    session -- its own table, a row, a transaction advisory lock -- or on pg_sleep() in its own
--    statement, a queue of the agent's sessions behind its own row, or a transaction left open
--    after the verb: each kept rows that the next write did not count (measured on 0.4.5 before
--    this: 18 rows in one burst against a budget of 3; tests/budget.sh, cases 9 to 11). The
--    library now writes one row here per agent and transaction at PRE_COMMIT -- after the deferred
--    triggers, the last thing before the commit -- and the budget sums these. Append-only.
CREATE TABLE agent_gate_internal.budget_spent (
    agent text NOT NULL,
    moved bigint NOT NULL CHECK (moved >= 0),
    at    timestamptz NOT NULL
);
CREATE INDEX budget_spent_agent_at ON agent_gate_internal.budget_spent (agent, at) INCLUDE (moved);
CREATE TRIGGER budget_spent_append_only BEFORE UPDATE OR DELETE ON agent_gate_internal.budget_spent
    FOR EACH ROW EXECUTE FUNCTION agent_gate_internal._append_only();
CREATE TRIGGER budget_spent_no_truncate BEFORE TRUNCATE ON agent_gate_internal.budget_spent
    FOR EACH STATEMENT EXECUTE FUNCTION agent_gate_internal._append_only();
SELECT pg_catalog.pg_extension_config_dump('agent_gate_internal.budget_spent', '');

CREATE FUNCTION agent_gate_internal._spend(p_agent text, p_moved bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    INSERT INTO agent_gate_internal.budget_spent (agent, moved, at)
    VALUES (p_agent, p_moved, clock_timestamp());
    RETURN p_moved;
END $$;

CREATE OR REPLACE FUNCTION agent_gate_internal._budget(p_agent text, p_lock boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, agent_gate_internal, pg_temp AS $$
DECLARE
    v_budget integer;
    v_window integer;
    v_since  timestamptz;
    v_from   timestamptz;
    v_used   bigint;
BEGIN
    PERFORM agent_gate_internal._only_the_gate();
    IF p_lock THEN
        SELECT a.max_rows_per_window, a.window_seconds, a.budget_since INTO v_budget, v_window, v_since
          FROM agent_gate_internal.agents a WHERE a.name = p_agent
           FOR NO KEY UPDATE;
    ELSE
        SELECT a.max_rows_per_window, a.window_seconds, a.budget_since INTO v_budget, v_window, v_since
          FROM agent_gate_internal.agents a WHERE a.name = p_agent;
    END IF;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    -- The window's start is computed once and handed to the sum as a parameter, so the sum reads
    -- budget_spent_agent_at whatever the window's length (tests/budget.sh, case 8). What this
    -- transaction kept and has not committed yet the library adds itself.
    v_from := greatest(clock_timestamp() - make_interval(secs => v_window),
                       coalesce(v_since, '-infinity'));
    EXECUTE 'SELECT coalesce(sum(s.moved), 0) FROM agent_gate_internal.budget_spent s
              WHERE s.agent = $2 AND s.at > $1'
       INTO v_used USING v_from, p_agent;
    RETURN jsonb_build_object('budget', v_budget, 'used', v_used, 'window_seconds', v_window);
END $$;
"#,
    name = "record_functions",
    finalize
);

/// What an agent may touch, from the live catalog and the agent's privileges.
/// Objects that belong to extensions are left out: they are the database's
/// machinery, not the application an agent works on.
pub(crate) const DISCOVER_SQL: &str = r#"
with params as (
    select $1::text as f, greatest(coalesce($2::int, 50), 1) as lim
),
rels as (
    select c.oid, n.nspname, c.relname, c.relkind
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
     cross join params p
     where c.relkind in ('r', 'p', 'v', 'm', 'f')
       and n.nspname not in ('pg_catalog', 'information_schema', 'agent_gate', 'agent_gate_internal')
       and n.nspname not like 'pg\_%'
       and has_schema_privilege(n.oid, 'USAGE')
       and has_table_privilege(c.oid, 'SELECT, INSERT, UPDATE, DELETE')
       and not exists (select 1 from pg_depend d
                        where d.classid = 'pg_class'::regclass and d.objid = c.oid and d.deptype = 'e')
       and (p.f is null
            or c.relname ilike '%' || p.f || '%'
            or n.nspname ilike '%' || p.f || '%'
            or coalesce(obj_description(c.oid, 'pg_class'), '') ilike '%' || p.f || '%')
),
rel_json as (
    select r.nspname, r.relname, jsonb_strip_nulls(jsonb_build_object(
        'relation', format('%I.%I', r.nspname, r.relname),
        'kind', case r.relkind when 'v' then 'view' when 'm' then 'materialized view'
                               when 'f' then 'foreign table' else 'table' end,
        'privileges', to_jsonb(array_remove(array[
            case when has_table_privilege(r.oid, 'SELECT') then 'select' end,
            case when has_table_privilege(r.oid, 'INSERT') then 'insert' end,
            case when has_table_privilege(r.oid, 'UPDATE') then 'update' end,
            case when has_table_privilege(r.oid, 'DELETE') then 'delete' end], null)),
        'write_refused', agent_gate_internal._unsafe_amplifier(r.oid, $3::bigint[]),
        'comment', obj_description(r.oid, 'pg_class'),
        'columns', (select jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                        'name', a.attname,
                        'type', format_type(a.atttypid, a.atttypmod),
                        'not_null', a.attnotnull,
                        'default', pg_get_expr(ad.adbin, ad.adrelid),
                        'comment', col_description(r.oid, a.attnum))) order by a.attnum)
                      from pg_attribute a
                      left join pg_attrdef ad on ad.adrelid = a.attrelid and ad.adnum = a.attnum
                     where a.attrelid = r.oid and a.attnum > 0 and not a.attisdropped
                       and has_column_privilege(r.oid, a.attnum, 'SELECT, INSERT, UPDATE')),
        'primary_key', (select to_jsonb(array_agg(a.attname order by k.ord))
                          from pg_constraint co
                         cross join lateral unnest(co.conkey) with ordinality as k(attnum, ord)
                          join pg_attribute a on a.attrelid = co.conrelid and a.attnum = k.attnum
                         where co.conrelid = r.oid and co.contype = 'p'),
        'foreign_keys', (select jsonb_agg(jsonb_build_object('constraint', co.conname,
                                                             'definition', pg_get_constraintdef(co.oid))
                                          order by co.conname)
                           from pg_constraint co
                          where co.conrelid = r.oid and co.contype = 'f'),
        'checks', (select jsonb_agg(pg_get_constraintdef(co.oid) order by co.conname)
                     from pg_constraint co
                    where co.conrelid = r.oid and co.contype = 'c')
    )) as j
    from rels r
),
funcs as (
    select n.nspname, p.proname, jsonb_strip_nulls(jsonb_build_object(
        'function', p.oid::regprocedure::text,
        'returns', pg_get_function_result(p.oid),
        'kind', case p.prokind when 'p' then 'procedure' else 'function' end,
        'volatility', case p.provolatile when 'i' then 'immutable' when 's' then 'stable' else 'volatile' end,
        'comment', obj_description(p.oid, 'pg_proc'))) as j
      from pg_proc p
      join pg_namespace n on n.oid = p.pronamespace
     cross join params pa
     where p.prokind in ('f', 'p')
       and n.nspname not in ('pg_catalog', 'information_schema', 'agent_gate', 'agent_gate_internal')
       and n.nspname not like 'pg\_%'
       and has_schema_privilege(n.oid, 'USAGE')
       and has_function_privilege(p.oid, 'EXECUTE')
       and not exists (select 1 from pg_depend d
                        where d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e')
       and (pa.f is null
            or p.proname ilike '%' || pa.f || '%'
            or coalesce(obj_description(p.oid, 'pg_proc'), '') ilike '%' || pa.f || '%')
)
select jsonb_build_object(
    'relations', coalesce((select jsonb_agg(j order by nspname, relname)
                             from (select * from rel_json order by nspname, relname
                                    limit (select lim from params)) x), '[]'::jsonb),
    'relations_total', (select count(*) from rel_json),
    'functions', coalesce((select jsonb_agg(j order by nspname, proname)
                             from (select * from funcs order by nspname, proname
                                    limit (select lim from params)) y), '[]'::jsonb),
    'functions_total', (select count(*) from funcs),
    'fingerprint', md5(coalesce((select string_agg(j::text, '|' order by nspname, relname) from rel_json), '')
                       || '#'
                       || coalesce((select string_agg(j::text, '|' order by nspname, proname) from funcs), '')),
    'how', 'propose(sql, intent[, params]) -> dry_run(proposal) -> commit(proposal). '
           || 'propose_and_commit(sql, intent[, params]) does propose + commit in one call (no dry_run between). '
           || 'Parameters travel as text: cast them in the SQL ($1::int).'
)
"#;
