-- Module 3 Gate 0, G0-1: the recovery hold.
--
-- After a restore of the primary database, Module 2 puts every freeze the
-- recovery journal shows as active back in force. When one cannot be put
-- back, the scope it protected is not enforceable, so Module 2 raises a
-- recovery hold for the tenant: while it is active Module 1 admits nothing
-- new and hands off nothing unsent for that tenant (lookup and fence only).
-- It is cleared only with the evidence of a fresh enforcement confirmation
-- (the reinstated fence's generation); no review or acceptance clears it.
-- The refused attempts are counted at each boundary.
CREATE TABLE steelmatter.recovery_holds (
    tenant_id          text   NOT NULL,
    hold_id            text   NOT NULL,
    recovery_ref       text   NOT NULL,
    fence_id           text   NOT NULL,
    witness_ref        text   NOT NULL,
    reason             text   NOT NULL,
    raised_at          timestamptz NOT NULL DEFAULT clock_timestamp(),
    refused_admissions bigint NOT NULL DEFAULT 0 CHECK (refused_admissions >= 0),
    refused_handoffs   bigint NOT NULL DEFAULT 0 CHECK (refused_handoffs >= 0),
    cleared_at         timestamptz,
    cleared_evidence   text,
    cleared_generation bigint,
    PRIMARY KEY (tenant_id, hold_id),
    CONSTRAINT recovery_hold_cleared CHECK ((cleared_at IS NULL) = (cleared_evidence IS NULL) AND (cleared_at IS NULL) = (cleared_generation IS NULL))
);
CREATE INDEX recovery_holds_active ON steelmatter.recovery_holds (tenant_id) WHERE cleared_at IS NULL;
GRANT SELECT, INSERT ON steelmatter.recovery_holds TO steelmatter_executor;
GRANT UPDATE (refused_admissions, refused_handoffs, cleared_at, cleared_evidence, cleared_generation) ON steelmatter.recovery_holds TO steelmatter_executor;

CREATE FUNCTION steelmatter.guard_recovery_hold() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'recovery hold %: holds are never deleted', OLD.hold_id USING ERRCODE = 'SM001';
    END IF;
    IF OLD.cleared_at IS NOT NULL THEN
        RAISE EXCEPTION 'recovery hold %: a cleared hold is immutable', OLD.hold_id USING ERRCODE = 'SM001';
    END IF;
    IF (NEW.recovery_ref, NEW.fence_id, NEW.witness_ref, NEW.reason, NEW.raised_at)
       IS DISTINCT FROM (OLD.recovery_ref, OLD.fence_id, OLD.witness_ref, OLD.reason, OLD.raised_at)
       OR NEW.refused_admissions < OLD.refused_admissions OR NEW.refused_handoffs < OLD.refused_handoffs THEN
        RAISE EXCEPTION 'recovery hold %: identity is immutable and counters only grow', OLD.hold_id USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER recovery_holds_guard BEFORE UPDATE OR DELETE ON steelmatter.recovery_holds
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_recovery_hold();
