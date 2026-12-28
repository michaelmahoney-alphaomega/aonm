-- Apply once using a PostgreSQL deployment/admin account before starting nodes.
-- Do not run these DDL statements using the node's runtime sink credentials.
CREATE TABLE IF NOT EXISTS network_monitor_zone_leases (
    zone_id TEXT PRIMARY KEY,
    term BIGINT NOT NULL CHECK (term >= 0),
    node_id TEXT,
    fencing_number BIGINT NOT NULL DEFAULT 0 CHECK (fencing_number >= 0),
    nonce UUID,
    lease_expires_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS network_metrics (
    message_id TEXT PRIMARY KEY,
    source_node TEXT NOT NULL,
    payload JSONB NOT NULL,
    election_term BIGINT,
    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS network_monitor_db_principals (
    database_role NAME PRIMARY KEY,
    zone_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    can_forward BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE OR REPLACE FUNCTION public.network_monitor_check_fence(
    p_zone_id TEXT,
    p_node_id TEXT,
    p_term BIGINT,
    p_fencing_token TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_fencing_number BIGINT;
    v_nonce UUID;
BEGIN
    IF p_fencing_token !~ '^[1-9][0-9]{0,18}:[0-9a-fA-F-]{36}$' THEN
        RETURN FALSE;
    END IF;
    v_fencing_number := split_part(p_fencing_token, ':', 1)::BIGINT;
    v_nonce := split_part(p_fencing_token, ':', 2)::UUID;

    IF NOT EXISTS (
        SELECT 1
        FROM public.network_monitor_db_principals
        WHERE database_role = SESSION_USER::NAME
          AND zone_id = p_zone_id
          AND node_id = p_node_id
          AND can_forward
    ) THEN
        RETURN FALSE;
    END IF;

    PERFORM 1
    FROM public.network_monitor_zone_leases
    WHERE zone_id = p_zone_id
      AND node_id = p_node_id
      AND term = p_term
      AND fencing_number = v_fencing_number
      AND nonce = v_nonce
      AND lease_expires_at > clock_timestamp()
    FOR SHARE;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.network_monitor_insert_metric(
    p_zone_id TEXT,
    p_node_id TEXT,
    p_term BIGINT,
    p_fencing_token TEXT,
    p_message_id TEXT,
    p_source_node TEXT,
    p_payload JSONB,
    p_election_term BIGINT
) RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT public.network_monitor_check_fence(
        p_zone_id, p_node_id, p_term, p_fencing_token
    ) THEN
        RAISE EXCEPTION 'leadership lease is no longer current'
            USING ERRCODE = '55000';
    END IF;

    INSERT INTO public.network_metrics
        (message_id, source_node, payload, election_term)
    VALUES
        (p_message_id, p_source_node, p_payload, p_election_term)
    ON CONFLICT (message_id) DO NOTHING;
END;
$$;

REVOKE ALL ON TABLE network_monitor_zone_leases FROM PUBLIC;
REVOKE ALL ON TABLE network_metrics FROM PUBLIC;
REVOKE ALL ON TABLE network_monitor_db_principals FROM PUBLIC;
REVOKE ALL ON FUNCTION public.network_monitor_check_fence(TEXT, TEXT, BIGINT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.network_monitor_insert_metric(
    TEXT, TEXT, BIGINT, TEXT, TEXT, TEXT, JSONB, BIGINT
) FROM PUBLIC;

-- Grant per-node roles explicitly. Example separation:
--   controller-candidate role: SELECT, INSERT, UPDATE on zone_leases
--   authorized sink role: EXECUTE on check_fence and insert_metric only
-- Never grant sink roles direct table access.
