-- Sign-in, the core of every Trio application: the people who signed in, their sign-in
-- attempts and sessions, the programs registered as service accounts, and the local
-- accounts. Applied in schema trio_identity.

CREATE TABLE people (
    person_id text COLLATE "C" PRIMARY KEY
        CHECK (person_id ~ '^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$'),
    subject text COLLATE "C" NOT NULL UNIQUE CHECK (char_length(subject) BETWEEN 1 AND 255),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    email text CHECK (char_length(email) <= 254),
    first_signed_in_at timestamptz NOT NULL DEFAULT now(),
    last_signed_in_at timestamptz NOT NULL DEFAULT now()
);

-- A sign-in that went to the provider and has not come back yet. The browser holds the
-- state; only its digest is kept.
CREATE TABLE pending_sign_ins (
    state_digest text COLLATE "C" PRIMARY KEY,
    code_verifier text NOT NULL,
    nonce text NOT NULL,
    return_to text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now()
);

-- The browser holds the session token; only its digest is kept.
CREATE TABLE sessions (
    token_digest text COLLATE "C" PRIMARY KEY,
    person_id text COLLATE "C" NOT NULL REFERENCES people ON DELETE CASCADE,
    groups text[] NOT NULL,
    administrator boolean NOT NULL,
    id_token text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX sessions_by_person ON sessions (person_id);

CREATE TABLE service_accounts (
    client_id text COLLATE "C" PRIMARY KEY CHECK (client_id ~ '^[!-~]{1,255}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);

-- People who sign in with a password kept here, when the application chooses local
-- accounts. Only the password's hash is kept.
CREATE TABLE accounts (
    person_id text COLLATE "C" PRIMARY KEY
        CHECK (person_id ~ '^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    email text CHECK (char_length(email) <= 254),
    password_hash text NOT NULL,
    administrator boolean NOT NULL,
    enabled boolean NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);
