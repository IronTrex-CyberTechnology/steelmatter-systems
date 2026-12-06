-- 0022 Module 1 §5C: delegated authority narrowed under the root mandate
-- (constitution M1-01, C01).
--
-- A grant is an immutable revision chain under one mandate. The mandate stays
-- the financial owner: a grant never credits or duplicates allowance; it only
-- narrows who may act, on which suppliers and deliveries, up to which amount
-- per operation and in which window. A child grant is created only under an
-- existing ACTIVE parent, with every constraint inside the parent's effective
-- constraints (intersection, never union). Revocation of an ancestor stops
-- new effects under every descendant. The parent is immutable in this
-- extension (no revise verb); narrowing is done by creating a child.
--
-- Depth is bounded (8). A cycle is impossible: a parent must already exist
-- and a grant's parent never changes.

CREATE TABLE steelmatter.grants (
    tenant_id        text   NOT NULL,
    grant_id         text   NOT NULL,
    mandate_id       text   NOT NULL,
    parent_grant_id  text,
    depth            integer NOT NULL CHECK (depth BETWEEN 1 AND 8),
    status           text   NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
    owner_principal  text   NOT NULL REFERENCES steelmatter.principals (principal_id),
    request_id       text   NOT NULL,
    request_digest   text   NOT NULL CHECK (request_digest ~ '^[a-f0-9]{64}$'),
    current_revision bigint NOT NULL CHECK (current_revision >= 1),
    created_at       timestamptz NOT NULL,
    revoked_at       timestamptz,
    revoked_by       text,
    PRIMARY KEY (tenant_id, grant_id),
    FOREIGN KEY (tenant_id, mandate_id) REFERENCES steelmatter.mandates (tenant_id, mandate_id),
    FOREIGN KEY (tenant_id, parent_grant_id) REFERENCES steelmatter.grants (tenant_id, grant_id),
    CONSTRAINT grant_parent_other CHECK (parent_grant_id IS NULL OR parent_grant_id <> grant_id),
    CONSTRAINT grant_revocation_consistent CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL)),
    -- Idempotent creation: one grant per (mandate, request_id).
    CONSTRAINT grant_request_unique UNIQUE (tenant_id, mandate_id, request_id)
);
CREATE INDEX grants_parent ON steelmatter.grants (tenant_id, parent_grant_id);

CREATE TABLE steelmatter.grant_revisions (
    tenant_id     text   NOT NULL,
    grant_id      text   NOT NULL,
    revision      bigint NOT NULL CHECK (revision >= 1),
    audience      text   NOT NULL,
    action_kinds  text[] NOT NULL CHECK (cardinality(action_kinds) BETWEEN 1 AND 20),
    actor_ids     text[] NOT NULL CHECK (cardinality(actor_ids) BETWEEN 1 AND 100),
    supplier_ids  text[] NOT NULL CHECK (cardinality(supplier_ids) BETWEEN 1 AND 100),
    delivery_ids  text[] NOT NULL CHECK (cardinality(delivery_ids) BETWEEN 1 AND 100),
    -- Per-operation ceiling in the mandate's currency (integer paise).
    ceiling_minor bigint NOT NULL CHECK (ceiling_minor BETWEEN 1 AND 9007199254740991),
    valid_from    timestamptz NOT NULL,
    valid_until   timestamptz NOT NULL,
    scope_digest  text   NOT NULL CHECK (scope_digest ~ '^[a-f0-9]{64}$'),
    issued_by     text   NOT NULL REFERENCES steelmatter.principals (principal_id),
    created_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, grant_id, revision),
    FOREIGN KEY (tenant_id, grant_id) REFERENCES steelmatter.grants (tenant_id, grant_id),
    CONSTRAINT grant_window CHECK (valid_until > valid_from)
);

-- The grant lineage an operation was authorised under, recorded when the
-- permit is issued and compared at admission and before any unsent work.
CREATE TABLE steelmatter.operation_grants (
    tenant_id    text   NOT NULL,
    op_ref       text   NOT NULL,
    grant_id     text   NOT NULL,
    revision     bigint NOT NULL,
    chain_digest text   NOT NULL CHECK (chain_digest ~ '^[a-f0-9]{64}$'),
    PRIMARY KEY (tenant_id, op_ref),
    FOREIGN KEY (tenant_id, op_ref) REFERENCES steelmatter.issuances (tenant_id, operation_id),
    FOREIGN KEY (tenant_id, grant_id, revision) REFERENCES steelmatter.grant_revisions (tenant_id, grant_id, revision)
);

-- An instruction created under a grant carries it for its whole life.
ALTER TABLE steelmatter.instructions ADD COLUMN grant_id text;
ALTER TABLE steelmatter.instructions ADD CONSTRAINT instructions_grant
    FOREIGN KEY (tenant_id, grant_id) REFERENCES steelmatter.grants (tenant_id, grant_id);

CREATE TRIGGER grant_revisions_guard BEFORE UPDATE OR DELETE ON steelmatter.grant_revisions
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();
CREATE TRIGGER operation_grants_guard BEFORE UPDATE OR DELETE ON steelmatter.operation_grants
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

-- A grant's identity, parent and lineage never change; only its status does,
-- once, from ACTIVE to REVOKED.
CREATE FUNCTION steelmatter.guard_grant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.tenant_id, NEW.grant_id, NEW.mandate_id, NEW.parent_grant_id, NEW.depth, NEW.owner_principal, NEW.request_id, NEW.request_digest,
        NEW.current_revision, NEW.created_at)
        IS DISTINCT FROM (OLD.tenant_id, OLD.grant_id, OLD.mandate_id, OLD.parent_grant_id, OLD.depth, OLD.owner_principal, OLD.request_id, OLD.request_digest,
        OLD.current_revision, OLD.created_at) THEN
        RAISE EXCEPTION 'grant %: identity and lineage are immutable', OLD.grant_id USING ERRCODE = 'SM001';
    END IF;
    IF OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED' THEN
        RAISE EXCEPTION 'grant %: a revoked grant stays revoked', OLD.grant_id USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER grants_guard BEFORE UPDATE ON steelmatter.grants FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_grant();

GRANT SELECT, INSERT ON steelmatter.grants, steelmatter.grant_revisions, steelmatter.operation_grants TO steelmatter_executor;
GRANT UPDATE (status, revoked_at, revoked_by) ON steelmatter.grants TO steelmatter_executor;
