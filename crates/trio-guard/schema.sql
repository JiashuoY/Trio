-- The guard of the hardened core: request limits, module switches, and lockdown.
-- Applied in schema trio_guard. Every process reads these rows at start and again at
-- the interval the application's guard policy sets. The settings row is created at
-- start from the policy's initial values, and every read checks it against the
-- policy's bounds; the schema keeps only the structural checks.

-- The request limits, one row.
CREATE TABLE settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    protection text NOT NULL CHECK (protection IN ('on', 'off')),
    requests_per_minute integer NOT NULL CHECK (requests_per_minute > 0),
    request_timeout_seconds integer NOT NULL CHECK (request_timeout_seconds > 0),
    refusal_wait_seconds integer NOT NULL CHECK (refusal_wait_seconds >= 0),
    changed_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL CHECK (changed_by <> '')
);

-- Module switches, keyed by module ID. A module without a row is on.
CREATE TABLE switches (
    module_id text COLLATE "C" PRIMARY KEY
        CHECK (module_id ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'),
    state text NOT NULL CHECK (state IN ('on', 'off')),
    reason text NOT NULL CHECK (reason <> ''),
    changed_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL CHECK (changed_by <> '')
);

-- Lockdown, one row: when on, every module is off for everyone but administrators.
CREATE TABLE lockdown (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    state text NOT NULL DEFAULT 'off' CHECK (state IN ('on', 'off')),
    reason text NOT NULL DEFAULT '',
    changed_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL DEFAULT 'trio' CHECK (changed_by <> '')
);

INSERT INTO lockdown DEFAULT VALUES;
