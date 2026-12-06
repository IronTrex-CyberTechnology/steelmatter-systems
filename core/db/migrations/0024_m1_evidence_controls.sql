-- 0024 Module 1 §5F: the signed control record of an operation's evidence.
--
-- After an operation's execution record exists, the engine builds one
-- control record binding the policy decision (with the assessment it
-- consumed and the review binding it relied on), the delegated grant
-- lineage and the typed pool allocations to the exact action digest, the
-- permit digest and the execution digest of the established outcome. The
-- canonical bytes never change once written; the signature is published
-- once by the evidence worker (SM-CONTROL+JWS). The record is exported in
-- the evidence bundle as control_jws and verified offline.

CREATE TABLE steelmatter.evidence_controls (
    tenant_id         text  NOT NULL,
    operation_id      text  NOT NULL,
    control_id        text  NOT NULL,
    control_canonical bytea NOT NULL,
    control_digest    text  NOT NULL CHECK (control_digest ~ '^[a-f0-9]{64}$'),
    control_jws       text,
    created_at        timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, operation_id),
    CONSTRAINT evidence_controls_id_unique UNIQUE (tenant_id, control_id),
    FOREIGN KEY (tenant_id, operation_id) REFERENCES steelmatter.issuances (tenant_id, operation_id)
);

CREATE FUNCTION steelmatter.guard_evidence_control() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'control_jws') IS DISTINCT FROM (to_jsonb(OLD) - 'control_jws') OR
       (OLD.control_jws IS NOT NULL AND NEW.control_jws IS DISTINCT FROM OLD.control_jws) THEN
        RAISE EXCEPTION 'control evidence is immutable' USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER evidence_controls_guard BEFORE UPDATE ON steelmatter.evidence_controls
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_evidence_control();
CREATE TRIGGER evidence_controls_no_delete BEFORE DELETE ON steelmatter.evidence_controls
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

GRANT SELECT, INSERT ON steelmatter.evidence_controls TO steelmatter_executor;
GRANT UPDATE (control_jws) ON steelmatter.evidence_controls TO steelmatter_executor;
