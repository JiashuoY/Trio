-- The audit trail of the hardened core: append-only events, recorded in the
-- transaction of the change they describe. Applied in schema trio_audit. The caps on
-- targets and details come from the application's audit policy and are checked in Rust;
-- the schema keeps only the structural checks.

CREATE TABLE events (
    position bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor_id text COLLATE "C" NOT NULL CHECK (char_length(actor_id) BETWEEN 1 AND 300),
    actor_kind text NOT NULL CHECK (actor_kind IN ('person', 'service')),
    client_address text CHECK (char_length(client_address) <= 64),
    action text NOT NULL CHECK (char_length(action) BETWEEN 1 AND 200),
    target text CHECK (char_length(target) >= 1),
    outcome text NOT NULL CHECK (outcome IN ('changed', 'refused')),
    detail jsonb NOT NULL CHECK (jsonb_typeof(detail) = 'object')
);

CREATE INDEX events_by_actor ON events (actor_id, position);
CREATE INDEX events_by_target ON events (target, position);

CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit events are append-only';
END
$$;

CREATE TRIGGER events_are_append_only
    BEFORE UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION refuse_change();

CREATE TRIGGER events_are_never_truncated
    BEFORE TRUNCATE ON events
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();
