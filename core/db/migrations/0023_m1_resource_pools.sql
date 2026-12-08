-- 0023 Module 1 §5D: typed resource pools (constitution M1-05, C05, C09).
--
-- The mandate's four buckets stay the sole monetary source for purchasing. A
-- pool adds a further finite dimension that one or more mandates (or grant
-- subtrees) draw on together, each with its own kind and release policy:
--
--   CAPACITY  a finite amount in a unit (INR integer paise for purchasing):
--             held at issuance, consumed on the settled matching effect,
--             released only on proven no effect or a pre-admission release;
--   SLOTS     concurrent permits: one slot held at issuance, released on a
--             proven end of the constrained activity (a terminal outcome);
--   WINDOW    a rolling count of admissions over window_seconds, counted on
--             the admission event and never refunded by a later failure.
--
-- Every change to an allocation or to capacity is written with an immutable
-- event. Capacity decreases below current exposure are refused (first
-- design); existing holds are never silently released.

CREATE TABLE steelmatter.resource_pools (
    tenant_id       text   NOT NULL,
    pool_id         text   NOT NULL,
    kind            text   NOT NULL CHECK (kind IN ('CAPACITY', 'SLOTS', 'WINDOW')),
    unit            text   NOT NULL CHECK (char_length(unit) BETWEEN 1 AND 32),
    capacity        bigint NOT NULL CHECK (capacity BETWEEN 0 AND 9007199254740991),
    revision        bigint NOT NULL CHECK (revision >= 1),
    window_seconds  bigint CHECK (window_seconds IS NULL OR window_seconds BETWEEN 1 AND 31536000),
    status          text   NOT NULL CHECK (status IN ('ACTIVE', 'FENCED')),
    owner_principal text   NOT NULL REFERENCES steelmatter.principals (principal_id),
    request_digest  text   NOT NULL CHECK (request_digest ~ '^[a-f0-9]{64}$'),
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, pool_id),
    CONSTRAINT pool_window_kind CHECK ((kind = 'WINDOW') = (window_seconds IS NOT NULL))
);

-- Which operations draw on a pool: every operation of the mandate, or only
-- those under a grant subtree ('*' = the whole mandate).
CREATE TABLE steelmatter.pool_bindings (
    tenant_id   text NOT NULL,
    pool_id     text NOT NULL,
    mandate_id  text NOT NULL,
    grant_scope text NOT NULL DEFAULT '*',
    PRIMARY KEY (tenant_id, pool_id, mandate_id, grant_scope),
    FOREIGN KEY (tenant_id, pool_id) REFERENCES steelmatter.resource_pools (tenant_id, pool_id),
    FOREIGN KEY (tenant_id, mandate_id) REFERENCES steelmatter.mandates (tenant_id, mandate_id)
);
CREATE INDEX pool_bindings_mandate ON steelmatter.pool_bindings (tenant_id, mandate_id);

CREATE TABLE steelmatter.resource_allocations (
    tenant_id      text   NOT NULL,
    pool_id        text   NOT NULL,
    op_ref         text   NOT NULL,
    allocation_key text   NOT NULL,
    quantity       bigint NOT NULL CHECK (quantity BETWEEN 1 AND 9007199254740991),
    state          text   NOT NULL CHECK (state IN ('HELD', 'CONSUMED', 'RELEASED')),
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, pool_id, op_ref),
    CONSTRAINT allocation_key_unique UNIQUE (tenant_id, pool_id, allocation_key),
    FOREIGN KEY (tenant_id, pool_id) REFERENCES steelmatter.resource_pools (tenant_id, pool_id),
    FOREIGN KEY (tenant_id, op_ref) REFERENCES steelmatter.issuances (tenant_id, operation_id)
);
CREATE INDEX resource_allocations_state ON steelmatter.resource_allocations (tenant_id, pool_id, state);

-- State transitions are applied once: HELD -> CONSUMED | RELEASED; CONSUMED
-- and RELEASED are final. Quantity and identity never change.
CREATE FUNCTION steelmatter.guard_allocation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.tenant_id, NEW.pool_id, NEW.op_ref, NEW.allocation_key, NEW.quantity, NEW.created_at)
        IS DISTINCT FROM (OLD.tenant_id, OLD.pool_id, OLD.op_ref, OLD.allocation_key, OLD.quantity, OLD.created_at) THEN
        RAISE EXCEPTION 'allocation %: identity and quantity are immutable', OLD.allocation_key USING ERRCODE = 'SM001';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state AND NOT (OLD.state = 'HELD' AND NEW.state IN ('CONSUMED', 'RELEASED')) THEN
        RAISE EXCEPTION 'allocation %: transition % -> % is not allowed', OLD.allocation_key, OLD.state, NEW.state USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER resource_allocations_guard BEFORE UPDATE ON steelmatter.resource_allocations
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_allocation();
CREATE TRIGGER resource_allocations_no_delete BEFORE DELETE ON steelmatter.resource_allocations
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

CREATE TABLE steelmatter.resource_events (
    tenant_id     text   NOT NULL,
    event_id      text   NOT NULL,
    pool_id       text   NOT NULL,
    op_ref        text,
    kind          text   NOT NULL CHECK (kind IN ('HOLD', 'CONSUME', 'RELEASE', 'COUNT', 'ADJUST_CAPACITY', 'FENCE', 'REBUILD')),
    delta         bigint NOT NULL CHECK (delta BETWEEN -9007199254740991 AND 9007199254740991),
    unit          text   NOT NULL,
    reason        text   NOT NULL,
    author        text   NOT NULL,
    pool_revision bigint NOT NULL,
    effective_at  timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, pool_id) REFERENCES steelmatter.resource_pools (tenant_id, pool_id)
);
-- Rolling windows count COUNT events over event time.
CREATE INDEX resource_events_window ON steelmatter.resource_events (tenant_id, pool_id, kind, effective_at);
CREATE TRIGGER resource_events_guard BEFORE UPDATE OR DELETE ON steelmatter.resource_events
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

-- Governed capacity adjustments, idempotent by adjustment_id.
CREATE TABLE steelmatter.resource_adjustments (
    tenant_id         text   NOT NULL,
    adjustment_id     text   NOT NULL,
    pool_id           text   NOT NULL,
    expected_revision bigint NOT NULL,
    delta             bigint NOT NULL,
    reason            text   NOT NULL,
    evidence_ref      text   NOT NULL,
    author            text   NOT NULL,
    content_digest    text   NOT NULL CHECK (content_digest ~ '^[a-f0-9]{64}$'),
    applied_at        timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, adjustment_id),
    FOREIGN KEY (tenant_id, pool_id) REFERENCES steelmatter.resource_pools (tenant_id, pool_id)
);
CREATE TRIGGER resource_adjustments_guard BEFORE UPDATE OR DELETE ON steelmatter.resource_adjustments
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

GRANT SELECT, INSERT ON steelmatter.resource_pools, steelmatter.pool_bindings, steelmatter.resource_allocations,
    steelmatter.resource_events, steelmatter.resource_adjustments TO steelmatter_executor;
GRANT UPDATE (capacity, revision, status, updated_at) ON steelmatter.resource_pools TO steelmatter_executor;
GRANT UPDATE (state, updated_at) ON steelmatter.resource_allocations TO steelmatter_executor;
