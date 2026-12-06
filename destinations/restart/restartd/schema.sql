-- smrestartd: the disposable staging destination for the service.restart
-- kind (Module 1 build §5E). One schema, owned by the service's own login.
--
-- jobs is keyed by op_ref: the destination's duplicate-recognition record
-- for the life of this database (the dedupe horizon). A restore of this
-- database loses rows written after the backup; the restore-proof record
-- (the recovery anchor's destination stream, outside this database) does
-- not, which is what lets the connector refuse a second restart for an
-- op_ref whose first attempt was erased.

CREATE SCHEMA restartd;

CREATE TABLE restartd.instance (
    one          boolean PRIMARY KEY DEFAULT true CHECK (one),
    incarnation  text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE restartd.services (
    service      text PRIMARY KEY,
    environment  text NOT NULL,
    revision     bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    status       text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE restartd.regions (
    service      text NOT NULL REFERENCES restartd.services (service),
    region       text NOT NULL,
    revision     bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    -- serving is the operator's intent for the region; the supervisor's
    -- live process health is read separately and never stored.
    serving      boolean NOT NULL DEFAULT true,
    PRIMARY KEY (service, region)
);

-- One row per op_ref the destination has decided on: a restart job, a
-- tombstone (fenced) or a refusal. Rows are never deleted or re-pointed.
CREATE TABLE restartd.jobs (
    op_ref          text PRIMARY KEY,
    state           text NOT NULL CHECK (state IN ('created', 'fenced', 'refused')),
    job_id          text,
    permit_digest   text NOT NULL DEFAULT '',
    company_ref     text NOT NULL DEFAULT '',
    material        jsonb,
    record          jsonb,
    job_state       text,
    seq             bigint NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at     timestamptz
);

CREATE SEQUENCE restartd.journal_seq;

CREATE TABLE restartd.journal (
    seq         bigint PRIMARY KEY,
    op_ref      text,
    event       text NOT NULL,
    job_id      text,
    detail      jsonb,
    at          timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION restartd.guard_jobs() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'restartd jobs are append-only' USING ERRCODE = 'SM001';
    END IF;
    IF NEW.op_ref <> OLD.op_ref OR NEW.state <> OLD.state OR NEW.permit_digest <> OLD.permit_digest OR NEW.seq <> OLD.seq THEN
        RAISE EXCEPTION 'restartd job % is immutable', OLD.op_ref USING ERRCODE = 'SM001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER jobs_guard BEFORE UPDATE OR DELETE ON restartd.jobs FOR EACH ROW EXECUTE FUNCTION restartd.guard_jobs();
