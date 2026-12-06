-- 0020 Module 1 §5A: the dispatch list projection pages on
-- (created_at, op_ref) descending under tenant scope. This index serves that
-- plan; the filtered-status variant is deferred until measured volume
-- justifies it. No grant changes: the executor already reads dispatches.

CREATE INDEX dispatches_list_order ON steelmatter.dispatches (tenant_id, created_at DESC, op_ref DESC);
