-- Module 3 Gate 0, G0-4: final-charge settlement.
--
-- A dispatch holds its full authorised exposure (amount_minor) until the
-- destination's final record is established. When the action kind reports a
-- final charge (ai.allowance: the provider's METERED charge), settlement
-- commits that charge and returns the unused remainder, once, on the mandate
-- and on every CAPACITY pool the operation holds.
--
-- Both columns stay NULL on rows settled before this migration: an older
-- record that has only its ceiling keeps its original meaning (the full
-- amount_minor was committed or released) and is never converted to an
-- actual charge by upgrade or recovery.

ALTER TABLE steelmatter.dispatches
    ADD COLUMN committed_minor bigint,
    ADD COLUMN released_minor  bigint,
    ADD CONSTRAINT dispatches_final_charge CHECK (
        (committed_minor IS NULL AND released_minor IS NULL) OR
        (committed_minor >= 0 AND released_minor >= 0 AND committed_minor + released_minor = amount_minor
            AND status IN ('COMMITTED', 'FENCED')));
GRANT UPDATE (committed_minor, released_minor) ON steelmatter.dispatches TO steelmatter_executor;

-- The settlement amounts are written once, by the transition that settles
-- the operation, and never change afterwards.
CREATE FUNCTION steelmatter.guard_dispatch_final_charge() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.committed_minor, NEW.released_minor) IS DISTINCT FROM (OLD.committed_minor, OLD.released_minor) AND NOT
        (OLD.committed_minor IS NULL AND OLD.released_minor IS NULL AND OLD.status IN ('PENDING', 'UNRESOLVED', 'HELD', 'MISMATCH')
            AND NEW.status IN ('COMMITTED', 'FENCED')) THEN
        RAISE EXCEPTION 'dispatch %: the settled charge is immutable', OLD.op_ref USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER dispatch_final_charge_guard BEFORE UPDATE ON steelmatter.dispatches
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_dispatch_final_charge();

-- A CAPACITY allocation keeps the quantity it held (immutable). When it is
-- consumed at a final charge below the hold, consumed_quantity is what the
-- pool counts as consumed; the rest of the hold is available again. NULL
-- means the whole quantity (every allocation consumed before this migration,
-- WINDOW counts, and a kind without a final charge).
ALTER TABLE steelmatter.resource_allocations
    ADD COLUMN consumed_quantity bigint,
    ADD CONSTRAINT allocation_consumed_quantity CHECK (
        consumed_quantity IS NULL OR (state = 'CONSUMED' AND consumed_quantity BETWEEN 0 AND quantity));
GRANT UPDATE (consumed_quantity) ON steelmatter.resource_allocations TO steelmatter_executor;

CREATE OR REPLACE FUNCTION steelmatter.guard_allocation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.tenant_id, NEW.pool_id, NEW.op_ref, NEW.allocation_key, NEW.quantity, NEW.created_at)
        IS DISTINCT FROM (OLD.tenant_id, OLD.pool_id, OLD.op_ref, OLD.allocation_key, OLD.quantity, OLD.created_at) THEN
        RAISE EXCEPTION 'allocation %: identity and quantity are immutable', OLD.allocation_key USING ERRCODE = 'SM001';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state AND NOT (OLD.state = 'HELD' AND NEW.state IN ('CONSUMED', 'RELEASED')) THEN
        RAISE EXCEPTION 'allocation %: transition % -> % is not allowed', OLD.allocation_key, OLD.state, NEW.state USING ERRCODE = 'SM001';
    END IF;
    -- The consumed quantity is set only by the one HELD -> CONSUMED move.
    IF NEW.consumed_quantity IS DISTINCT FROM OLD.consumed_quantity AND NOT
        (OLD.consumed_quantity IS NULL AND OLD.state = 'HELD' AND NEW.state = 'CONSUMED') THEN
        RAISE EXCEPTION 'allocation %: the consumed quantity is immutable', OLD.allocation_key USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
