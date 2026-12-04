-- 0020 R1: order approval configuration changes against admission.
--
-- Approval policies, approver entitlements and principal status are trusted
-- configuration written by a database administrator (0017); the engine only
-- reads them. A plain read cannot be ordered against a concurrent change:
-- an admission could read the old configuration, the change could commit,
-- and the admission could still commit a dispatch on the old approval state.
--
-- Every engine transaction that reads this configuration to decide on an
-- approval first takes one transaction-scoped advisory lock in SHARE mode.
-- Every statement that changes the configuration takes the same lock in
-- EXCLUSIVE mode through the triggers below, before it changes anything.
-- So a change waits for every admission that already read the old state to
-- commit or abort, and an admission that reads after the change began waits
-- for it to commit and then reads the new state (READ COMMITTED). Once a
-- revocation or a stricter threshold has committed, no uncommitted dispatch
-- can rely on the earlier state. Inserting the first policy row of a tenant
-- is ordered the same way; there is no row to lock in that case, which is
-- why this is not a row lock.
--
-- An advisory lock needs no table privilege: the executor keeps SELECT only
-- on these tables and still cannot change them. The lock is released at the
-- end of the transaction that took it.

CREATE FUNCTION steelmatter.order_approval_config_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('steelmatter.approval_config', 0));
    RETURN NULL;
END $$;

CREATE TRIGGER approval_policies_order BEFORE INSERT OR UPDATE OR DELETE ON steelmatter.approval_policies
    FOR EACH STATEMENT EXECUTE FUNCTION steelmatter.order_approval_config_change();
CREATE TRIGGER approval_policies_order_truncate BEFORE TRUNCATE ON steelmatter.approval_policies
    FOR EACH STATEMENT EXECUTE FUNCTION steelmatter.order_approval_config_change();

CREATE TRIGGER approver_entitlements_order BEFORE INSERT OR UPDATE OR DELETE ON steelmatter.approver_entitlements
    FOR EACH STATEMENT EXECUTE FUNCTION steelmatter.order_approval_config_change();
CREATE TRIGGER approver_entitlements_order_truncate BEFORE TRUNCATE ON steelmatter.approver_entitlements
    FOR EACH STATEMENT EXECUTE FUNCTION steelmatter.order_approval_config_change();

-- Only the columns an approval decision reads; creating a principal cannot
-- make an existing approval insufficient.
CREATE TRIGGER principals_approval_order BEFORE UPDATE OF enabled, tenant_id OR DELETE ON steelmatter.principals
    FOR EACH STATEMENT EXECUTE FUNCTION steelmatter.order_approval_config_change();
CREATE TRIGGER principals_approval_order_truncate BEFORE TRUNCATE ON steelmatter.principals
    FOR EACH STATEMENT EXECUTE FUNCTION steelmatter.order_approval_config_change();
