-- 0.4.4 -> 0.4.5
--
-- One function changes: agent_gate_internal._budget(), which every commit calls. Up to 0.4.4
-- it computed the window's start inside its query with clock_timestamp(); a volatile value
-- cannot be searched with an index, so each commit read every execution the gate had ever
-- recorded -- 190 ms per write on a record of 865,000, and growing with it. The start is now
-- computed first and handed to the sum as a parameter. What it counts does not change.
-- tests/budget.sh, case 8, fails against 0.4.4 and passes here. Also a README rewritten as a
-- front page, with the reference moved to docs/; see CHANGELOG.md.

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
