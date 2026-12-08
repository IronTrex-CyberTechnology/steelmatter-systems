-- Module 3 Gate 0, G0-3: the clock of the destination's minimum
-- read-after-write consistency window.
--
-- handoff_at is written once, by the transaction that records the first
-- destination answer for an operation that was still PENDING: no request for
-- the operation is sent by the engine after that point (an UNRESOLVED
-- operation is only looked up and fenced). A no-effect release must wait
-- until the route's declared consistency window has passed since then.
-- Rows that left PENDING before this migration take their last recorded
-- answer as the handoff time: never earlier than the real handoff, so the
-- window is never cut short for them.
ALTER TABLE steelmatter.dispatches ADD COLUMN handoff_at timestamptz;
UPDATE steelmatter.dispatches SET handoff_at = updated_at WHERE status <> 'PENDING';
GRANT UPDATE (handoff_at) ON steelmatter.dispatches TO steelmatter_executor;

CREATE FUNCTION steelmatter.guard_dispatch_handoff() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.handoff_at IS DISTINCT FROM OLD.handoff_at AND OLD.handoff_at IS NOT NULL THEN
        RAISE EXCEPTION 'dispatch %: the handoff time is immutable', OLD.op_ref USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER dispatch_handoff_guard BEFORE UPDATE ON steelmatter.dispatches
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_dispatch_handoff();
