-- 0021 Module 1 §5B: versioned policy decisions and Module 4 assessment
-- binding (constitution M1-03, C03; M1-04 review binding).
--
-- A route's policy is an immutable, append-only series of revisions with one
-- active pointer. Publication is an administrative change by an entitled
-- policy administrator and is audited. Assessments are submitted only by the
-- risk service's own principal kind (ASSESSOR); the same ID with the same
-- content is an idempotent repeat, the same ID with different content is a
-- conflict. Every policy decision the engine takes at evaluation or admission
-- is appended with its inputs; an admitted operation names the decision it
-- was admitted under. An approval that satisfies a review obligation is bound
-- to the decision and the material review digest it was shown.
--
-- All history tables are append-only for every role (triggers), including
-- administrators; only the active pointer moves.

ALTER TABLE steelmatter.principals DROP CONSTRAINT principals_kind_check;
ALTER TABLE steelmatter.principals ADD CONSTRAINT principals_kind_check
    CHECK (kind IN ('OWNER', 'ISSUER', 'ACTOR', 'OBSERVER', 'OPERATOR', 'ASSESSOR'));

-- Trusted configuration: who may publish policy for a tenant.
CREATE TABLE steelmatter.policy_administrators (
    tenant_id text    NOT NULL,
    principal text    NOT NULL REFERENCES steelmatter.principals (principal_id),
    enabled   boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, principal)
);

CREATE TABLE steelmatter.policy_versions (
    tenant_id    text   NOT NULL,
    route_id     text   NOT NULL,
    revision     bigint NOT NULL CHECK (revision >= 1 AND revision <= 9007199254740991),
    rules        jsonb  NOT NULL,
    rules_digest text   NOT NULL CHECK (rules_digest ~ '^[a-f0-9]{64}$'),
    issued_by    text   NOT NULL REFERENCES steelmatter.principals (principal_id),
    reason       text   CHECK (reason IS NULL OR char_length(reason) BETWEEN 1 AND 2000),
    effective_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, route_id, revision)
);

CREATE TABLE steelmatter.active_policy (
    tenant_id  text   NOT NULL,
    route_id   text   NOT NULL,
    revision   bigint NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, route_id),
    FOREIGN KEY (tenant_id, route_id, revision) REFERENCES steelmatter.policy_versions (tenant_id, route_id, revision)
);

-- AdministrativeChange: before/after revision, actor, reason, effective time.
CREATE TABLE steelmatter.policy_audit (
    tenant_id         text   NOT NULL,
    audit_id          text   NOT NULL,
    route_id          text   NOT NULL,
    previous_revision bigint NOT NULL CHECK (previous_revision >= 0),
    revision          bigint NOT NULL CHECK (revision >= 1),
    actor             text   NOT NULL,
    reason            text,
    recorded_at       timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, audit_id)
);

CREATE TABLE steelmatter.action_assessments (
    tenant_id       text   NOT NULL,
    assessment_id   text   NOT NULL,
    instruction_id  text   NOT NULL,
    action_revision bigint NOT NULL CHECK (action_revision >= 1),
    action_digest   text   NOT NULL CHECK (action_digest ~ '^[a-f0-9]{64}$'),
    route_id        text   NOT NULL,
    context_digest  text   NOT NULL CHECK (context_digest ~ '^[a-f0-9]{64}$'),
    profile_version text   NOT NULL,
    mode            text   NOT NULL CHECK (mode IN ('ENFORCE', 'SHADOW')),
    run_status      text   NOT NULL CHECK (run_status IN ('COMPLETE', 'PARTIAL', 'FAILED')),
    observed_at     timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    check_results   jsonb  NOT NULL,
    content_digest  text   NOT NULL CHECK (content_digest ~ '^[a-f0-9]{64}$'),
    producer_id     text   NOT NULL REFERENCES steelmatter.principals (principal_id),
    recorded_at     timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, assessment_id),
    CONSTRAINT assessment_window CHECK (expires_at > observed_at)
);
-- Eligible assessments by subject, newest observation first.
CREATE INDEX action_assessments_subject ON steelmatter.action_assessments
    (tenant_id, route_id, instruction_id, action_revision, profile_version, observed_at DESC);

CREATE TABLE steelmatter.policy_decisions (
    tenant_id             text   NOT NULL,
    decision_id           text   NOT NULL,
    instruction_id        text   NOT NULL,
    action_revision       bigint NOT NULL,
    action_digest         text   NOT NULL CHECK (action_digest ~ '^[a-f0-9]{64}$'),
    route_id              text   NOT NULL,
    policy_revision       bigint NOT NULL,
    assessment_id         text,
    context_digest        text   NOT NULL CHECK (context_digest ~ '^[a-f0-9]{64}$'),
    stage                 text   NOT NULL CHECK (stage IN ('EVALUATION', 'ADMISSION', 'RECOVERED')),
    outcome               text   NOT NULL CHECK (outcome IN ('ALLOW', 'REQUIRE_APPROVAL', 'DENY')),
    effective_obligations jsonb  NOT NULL,
    reasons               jsonb  NOT NULL,
    missing_checks        jsonb  NOT NULL,
    review_digest         text   CHECK (review_digest IS NULL OR review_digest ~ '^[a-f0-9]{64}$'),
    decided_at            timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, decision_id),
    FOREIGN KEY (tenant_id, instruction_id, action_revision)
        REFERENCES steelmatter.action_revisions (tenant_id, instruction_id, action_revision),
    FOREIGN KEY (tenant_id, route_id, policy_revision) REFERENCES steelmatter.policy_versions (tenant_id, route_id, revision),
    FOREIGN KEY (tenant_id, assessment_id) REFERENCES steelmatter.action_assessments (tenant_id, assessment_id)
);
CREATE INDEX policy_decisions_subject ON steelmatter.policy_decisions (tenant_id, instruction_id, action_revision, decided_at DESC);

-- The decision an operation was admitted under (synthetic admission or R1
-- dispatch; both share the permit's operation ID).
CREATE TABLE steelmatter.admission_decisions (
    tenant_id   text NOT NULL,
    op_ref      text NOT NULL,
    decision_id text NOT NULL,
    PRIMARY KEY (tenant_id, op_ref),
    FOREIGN KEY (tenant_id, op_ref) REFERENCES steelmatter.issuances (tenant_id, operation_id),
    FOREIGN KEY (tenant_id, decision_id) REFERENCES steelmatter.policy_decisions (tenant_id, decision_id)
);

-- An approval given against shown review facts. decision_id is the latest
-- persisted decision for the subject when the approval was recorded
-- (provenance); the binding that evaluation and admission check is the
-- review digest of the facts shown.
CREATE TABLE steelmatter.approval_bindings (
    tenant_id      text NOT NULL,
    approval_id    text NOT NULL REFERENCES steelmatter.approvals (approval_id),
    decision_id    text,
    review_digest  text NOT NULL CHECK (review_digest ~ '^[a-f0-9]{64}$'),
    review_profile text NOT NULL,
    PRIMARY KEY (tenant_id, approval_id),
    FOREIGN KEY (tenant_id, decision_id) REFERENCES steelmatter.policy_decisions (tenant_id, decision_id)
);

CREATE FUNCTION steelmatter.guard_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%: rows are append-only', TG_TABLE_NAME USING ERRCODE = 'SM001';
END $$;
CREATE TRIGGER policy_versions_guard BEFORE UPDATE OR DELETE ON steelmatter.policy_versions
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();
CREATE TRIGGER policy_audit_guard BEFORE UPDATE OR DELETE ON steelmatter.policy_audit
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();
CREATE TRIGGER action_assessments_guard BEFORE UPDATE OR DELETE ON steelmatter.action_assessments
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();
CREATE TRIGGER policy_decisions_guard BEFORE UPDATE OR DELETE ON steelmatter.policy_decisions
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();
CREATE TRIGGER admission_decisions_guard BEFORE UPDATE OR DELETE ON steelmatter.admission_decisions
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();
CREATE TRIGGER approval_bindings_guard BEFORE UPDATE OR DELETE ON steelmatter.approval_bindings
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

GRANT SELECT ON steelmatter.policy_administrators TO steelmatter_executor;
GRANT SELECT, INSERT ON steelmatter.policy_versions, steelmatter.policy_audit, steelmatter.action_assessments,
    steelmatter.policy_decisions, steelmatter.admission_decisions, steelmatter.approval_bindings TO steelmatter_executor;
GRANT SELECT, INSERT ON steelmatter.active_policy TO steelmatter_executor;
GRANT UPDATE (revision, updated_at) ON steelmatter.active_policy TO steelmatter_executor;
