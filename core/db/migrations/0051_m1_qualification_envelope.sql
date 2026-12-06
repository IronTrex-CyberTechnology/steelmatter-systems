-- Module 3 Qualification Envelope v1 at Module 1's boundary (QE-1 to QE-3).
--
-- qualification_heads: the current authorised envelope of each route, moved
-- only by compare-and-swap publication. qualification_head_history keeps
-- every published envelope. qualification_revocations is append-only: an
-- envelope payload digest, a bound artifact digest or a signing key.
-- qualification_observations holds the last accepted observer observation
-- per route. qualification_decisions binds the generation that was
-- evaluated to the operation at each boundary.
CREATE TABLE steelmatter.qualification_heads (
    tenant_id      text   NOT NULL,
    route_id       text   NOT NULL,
    generation     bigint NOT NULL CHECK (generation >= 1),
    payload_sha256 text   NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    envelope_jws   text   NOT NULL,
    published_by   text   NOT NULL,
    published_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, route_id)
);
CREATE TABLE steelmatter.qualification_head_history (
    tenant_id      text   NOT NULL,
    route_id       text   NOT NULL,
    generation     bigint NOT NULL,
    payload_sha256 text   NOT NULL,
    envelope_jws   text   NOT NULL,
    published_by   text   NOT NULL,
    published_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, route_id, generation)
);
CREATE TRIGGER qualification_head_history_guard BEFORE UPDATE OR DELETE ON steelmatter.qualification_head_history
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

CREATE TABLE steelmatter.qualification_revocations (
    tenant_id  text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('ENVELOPE', 'ARTIFACT', 'KEY')),
    value      text NOT NULL,
    reason     text NOT NULL,
    revoked_by text NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, kind, value)
);
CREATE TRIGGER qualification_revocations_guard BEFORE UPDATE OR DELETE ON steelmatter.qualification_revocations
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

CREATE TABLE steelmatter.qualification_observations (
    tenant_id        text   NOT NULL,
    route_id         text   NOT NULL,
    generation       bigint NOT NULL,
    sequence         bigint NOT NULL,
    observed_at      timestamptz NOT NULL,
    mandatory_failed boolean NOT NULL DEFAULT false,
    signal_delayed   boolean NOT NULL DEFAULT false,
    source           text   NOT NULL,
    recorded_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, route_id)
);

CREATE TABLE steelmatter.qualification_decisions (
    tenant_id      text   NOT NULL,
    op_ref         text   NOT NULL,
    boundary       text   NOT NULL CHECK (boundary IN ('admission', 'handoff')),
    generation     bigint NOT NULL,
    payload_sha256 text   NOT NULL,
    state          text   NOT NULL,
    reason         text   NOT NULL,
    decided_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, op_ref, boundary)
);

GRANT SELECT, INSERT ON steelmatter.qualification_heads, steelmatter.qualification_head_history, steelmatter.qualification_revocations,
    steelmatter.qualification_observations, steelmatter.qualification_decisions TO steelmatter_executor;
GRANT UPDATE (generation, payload_sha256, envelope_jws, published_by, published_at) ON steelmatter.qualification_heads TO steelmatter_executor;
GRANT UPDATE (generation, sequence, observed_at, mandatory_failed, signal_delayed, source, recorded_at) ON steelmatter.qualification_observations TO steelmatter_executor;
GRANT UPDATE (generation, payload_sha256, state, reason, decided_at) ON steelmatter.qualification_decisions TO steelmatter_executor;
