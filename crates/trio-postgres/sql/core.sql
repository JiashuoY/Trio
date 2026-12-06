-- The core's records of the storage itself, which are not an option: the profile the
-- database belongs to, claimed at its first start, and the policy digest of every
-- start. Applied in schema trio_core. Triggers keep both tables append-only: the owner
-- is written once, and starts are only ever added.

CREATE TABLE owner (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    profile text NOT NULL CHECK (profile <> ''),
    claimed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE starts (
    position bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    policy_digest text NOT NULL CHECK (policy_digest <> '')
);

CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the owner and the start history are append-only';
END
$$;

CREATE TRIGGER owner_is_append_only
    BEFORE UPDATE OR DELETE ON owner
    FOR EACH ROW EXECUTE FUNCTION refuse_change();

CREATE TRIGGER owner_is_never_truncated
    BEFORE TRUNCATE ON owner
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();

CREATE TRIGGER starts_are_append_only
    BEFORE UPDATE OR DELETE ON starts
    FOR EACH ROW EXECUTE FUNCTION refuse_change();

CREATE TRIGGER starts_are_never_truncated
    BEFORE TRUNCATE ON starts
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();
