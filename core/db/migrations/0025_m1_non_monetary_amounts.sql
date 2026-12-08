-- 0025 Module 1 §5E: non-monetary action kinds hold nothing.
--
-- A service.restart (the second qualified kind) carries amount_minor 0 on
-- its action revision, issuance, approval, dispatch and obligation: the
-- mandate buckets move by 0 and only typed SLOTS and WINDOW pools apply.
-- The purchase kind keeps its own rule (at least 1) in the engine
-- (buildAction) and at the destination; these checks keep the arithmetic
-- bounds and refuse negatives for every kind.

ALTER TABLE steelmatter.action_revisions DROP CONSTRAINT action_revisions_amount_minor_check,
    ADD CONSTRAINT action_revisions_amount_minor_check CHECK (amount_minor BETWEEN 0 AND 9007199254740991);
ALTER TABLE steelmatter.issuances DROP CONSTRAINT issuances_amount_minor_check,
    ADD CONSTRAINT issuances_amount_minor_check CHECK (amount_minor BETWEEN 0 AND 9007199254740991);
ALTER TABLE steelmatter.obligations DROP CONSTRAINT obligations_amount_minor_check,
    ADD CONSTRAINT obligations_amount_minor_check CHECK (amount_minor BETWEEN 0 AND 9007199254740991);
ALTER TABLE steelmatter.dispatches DROP CONSTRAINT dispatches_amount_minor_check,
    ADD CONSTRAINT dispatches_amount_minor_check CHECK (amount_minor BETWEEN 0 AND 9007199254740991);
ALTER TABLE steelmatter.approvals DROP CONSTRAINT approvals_amount_minor_check,
    ADD CONSTRAINT approvals_amount_minor_check CHECK (amount_minor BETWEEN 0 AND 9007199254740991);
