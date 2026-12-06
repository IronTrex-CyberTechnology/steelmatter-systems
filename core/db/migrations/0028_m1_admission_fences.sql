-- 0028 Module 2 containment (engineering build §6, "Containment and
-- recovery ordering"): the admission fence Module 1 enforces for Module 2.
--
-- A fence names a scope (tenant plus any of actor, mandate, source system
-- and audience) and a control generation. While it is effective, Module 1
-- refuses new dispatch intents in that scope under the admission locks (so a
-- fence that commits first blocks the dispatch, and a dispatch that commits
-- first stays accountable) and the settle worker never sends previously
-- unsent work in that scope: lookup and fence only. Resuming records the
-- release with its own generation; nothing here is ever deleted.
CREATE TABLE steelmatter.admission_fences (
    tenant_id      text   NOT NULL,
    fence_id       text   NOT NULL,
    scope          jsonb  NOT NULL,
    actor_ids      text[] NOT NULL DEFAULT '{}',
    mandate_ids    text[] NOT NULL DEFAULT '{}',
    source_systems text[] NOT NULL DEFAULT '{}',
    audiences      text[] NOT NULL DEFAULT '{}',
    reason         text   NOT NULL,
    requested_by   text   NOT NULL,
    generation     bigint NOT NULL CHECK (generation >= 1),
    effective_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    released_at    timestamptz,
    released_by    text,
    release_generation bigint,
    PRIMARY KEY (tenant_id, fence_id)
);
CREATE INDEX admission_fences_active ON steelmatter.admission_fences (tenant_id) WHERE released_at IS NULL;
GRANT SELECT, INSERT ON steelmatter.admission_fences TO steelmatter_executor;
GRANT UPDATE (released_at, released_by, release_generation) ON steelmatter.admission_fences TO steelmatter_executor;

CREATE FUNCTION steelmatter.guard_admission_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'admission fence %: fences are never deleted', OLD.fence_id USING ERRCODE = 'SM001';
    END IF;
    IF OLD.released_at IS NOT NULL THEN
        RAISE EXCEPTION 'admission fence %: a released fence is immutable', OLD.fence_id USING ERRCODE = 'SM001';
    END IF;
    IF (NEW.scope, NEW.actor_ids, NEW.mandate_ids, NEW.source_systems, NEW.audiences, NEW.reason, NEW.requested_by, NEW.generation, NEW.effective_at)
       IS DISTINCT FROM (OLD.scope, OLD.actor_ids, OLD.mandate_ids, OLD.source_systems, OLD.audiences, OLD.reason, OLD.requested_by, OLD.generation, OLD.effective_at) THEN
        RAISE EXCEPTION 'admission fence %: scope and generation are immutable', OLD.fence_id USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER admission_fences_guard BEFORE UPDATE OR DELETE ON steelmatter.admission_fences
    FOR EACH ROW EXECUTE FUNCTION steelmatter.guard_admission_fence();
