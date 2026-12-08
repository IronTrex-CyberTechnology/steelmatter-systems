-- 0026 Module 1 acceptance cases M1-T15, M1-T21, M1-T22 and M1-T23.
--
-- conflict_facts (M1-T15): when a destination reports more than one row for
-- an op_ref, or a row that differs from the authorised action, every row is
-- preserved here exactly as reported and the operation is classified
-- MISMATCH; nothing selects one of them as success.
ALTER TABLE steelmatter.dispatches ADD COLUMN conflict_facts jsonb;
GRANT UPDATE (conflict_facts) ON steelmatter.dispatches TO steelmatter_executor;

-- usage_projection (M1-T21): a billable-usage projection maintained from
-- delivered outbox events, deduplicated by event_id, rebuilt from the
-- authoritative records on demand and compared with them by the meter.
CREATE TABLE steelmatter.usage_projection (
    tenant_id  text   NOT NULL,
    measure    text   NOT NULL,
    count      bigint NOT NULL CHECK (count >= 0),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, measure)
);
GRANT SELECT, INSERT, UPDATE ON steelmatter.usage_projection TO steelmatter_executor; -- never DELETE: a rebuild rewrites counts in place

-- qualifications (M1-T22): the destination fingerprint (add-on versions,
-- privileges, writer topology) a coverage claim was recorded against. A
-- changed fingerprint withdraws the claim until a new record follows the
-- affected qualification rerun.
CREATE TABLE steelmatter.qualifications (
    qualification_id   text PRIMARY KEY,
    route_id           text NOT NULL,
    fingerprint_digest text NOT NULL CHECK (fingerprint_digest ~ '^[a-f0-9]{64}$'),
    fingerprint        jsonb NOT NULL,
    recorded_by        text NOT NULL,
    run_ref            text NOT NULL,
    recorded_at        timestamptz NOT NULL
);
CREATE INDEX qualifications_route_idx ON steelmatter.qualifications (route_id, recorded_at DESC);
GRANT SELECT, INSERT ON steelmatter.qualifications TO steelmatter_executor;
CREATE TRIGGER qualifications_no_update BEFORE UPDATE OR DELETE ON steelmatter.qualifications
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();

-- route_retirements (M1-T23): a retired route stops every new write; the
-- unresolved exposure at retirement, its retained proof and the named
-- recovery owner are recorded once.
CREATE TABLE steelmatter.route_retirements (
    route_id       text PRIMARY KEY,
    retired_at     timestamptz NOT NULL,
    retired_by     text NOT NULL,
    recovery_owner text NOT NULL,
    reason         text NOT NULL,
    report         jsonb NOT NULL
);
GRANT SELECT, INSERT ON steelmatter.route_retirements TO steelmatter_executor;
CREATE TRIGGER route_retirements_no_update BEFORE UPDATE OR DELETE ON steelmatter.route_retirements
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_append_only();
