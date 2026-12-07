# service.restart staging destination (Module 1 build §5E)

The second qualified action kind. `cmd/smrestartd` is a disposable staging
orchestrator: one real worker process per region of a service, restarted on
an authorised Steelmatter operation. `core/connector/restart` is the
engine's connector for it. Both exist to qualify the restart profile end to
end (API, approval, shared concurrency limit, dispatch, readback, recovery
and evidence) before any production orchestrator is connected; neither
holds production data or a Steelmatter credential.

## Routing profile

| Item | Value |
|---|---|
| Kind | `service.restart` (`schemas/action.service-restart.schema.json`, digest domain `steelmatter:action.service-restart:v1`) |
| Material fields | `service`, `service_revision`, `environment`, `region`, `region_revision`, `window_from`, `window_until`, `require_other_region_serving` |
| Counterparty / location | the service (mandate `supplier_ids`) and the region (mandate `delivery_ids`); their protected revisions are read from the destination when the action is built and compared again at authorisation and inside the job's create |
| Money | none: the permit holds `amount_minor` 0 and the mandate buckets move by 0; CAPACITY pools never apply; SLOTS and WINDOW pools do |
| Stable identity | the restart job's idempotency key is the op_ref (`restartd.jobs.op_ref`) |
| Dedupe horizon | the job table for the life of the staging database, plus the recovery anchor's destination stream (`CREATE_INTENT`, `BLOCK`, `CREATE_DONE`) which survives a restore of the staging database |
| Success | the job state `SUCCEEDED`: the old process stopped, a new one started and answering its health check (old and new PIDs are in the record); with `require_other_region_serving`, the region healthy again |
| Capability | execute, lookup, fence, observe, readiness; proves no effect (fence under the restore-proof record); no unattended automatic retry of an unsent create beyond the engine's own settle loop |
| Deployment | `STEELMATTER_CONNECTOR=restart`, `STEELMATTER_RESTART_URL`, `STEELMATTER_RESTART_EXECUTOR_TOKEN`, `STEELMATTER_RESTART_OBSERVER_TOKEN` (`cmd/steelmatter/connector.go`); the engine then enables only this kind (`engine.Config.Kinds`) |

## Credentials and privileged exclusions

- **Executor token**: `sm_create`, `sm_fence`, `sm_readiness`, `sm_lookup`. It
  cannot define services, change revisions, stop regions or read the
  journal.
- **Observer token**: `sm_lookup`, `sm_observe`, `sm_list_since`, the service
  and region revision reads. Read-only; an observe-only engine deployment
  holds only this token.
- **Admin token**: `admin_define_service`, `admin_set_serving`,
  `admin_bump_revision`, `admin_health`, `admin_stop_region`,
  `admin_start_region`. Operators only; never given to the engine.
- The service listens on a loopback address only and holds no Steelmatter
  key or database credential. Its own database login is the only credential
  it has, besides the anchor destination-writer URL for the restore-proof
  record.
- A supervised service inherits none of these. It is started with
  `SMRESTART_SERVICE` and `SMRESTART_REGION` and, from smrestartd's own
  environment, only `PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, `TZ`,
  `SMRESTART_SERVICES_DIR` and `SMRESTART_EVIDENCE_DIR`: no token, no
  database URL, no `SMRESTARTD_*` or `STEELMATTER_*` variable.
- A clean environment is not enough on its own: a process running as
  smrestartd's own user can still read smrestartd's environment (`ps -E`,
  `/proc/<pid>/environ`) and that user's key files. So `smrestartd serve`
  runs supervised services as a separate account,
  `SMRESTARTD_WORKER_USER` (not root, not smrestartd's own user or primary
  group, no supplementary groups, its own process group, working directory
  `/`, `HOME` set to that account's home). smrestartd must then start as root
  or with `CAP_SETUID`, `CAP_SETGID` and `CAP_KILL` (it has to stop a
  service that runs as another user); the launcher, the service
  executables and the evidence directory must be readable (and the evidence
  directory writable) by that account, and nothing else of smrestartd's.
  Without `SMRESTARTD_WORKER_USER`, `smrestartd serve` refuses to start
  unless `SMRESTARTD_SHARED_WORKER_USER=local-demo-only` is set, which runs
  services as its own user, unisolated, and logs a warning: for a laptop
  demo with your own services only. The quickstart sets it.

## Destination semantics (D1 v1.4, D5 v3)

`sm_create` decides under a per-op_ref lock, in this order: restore
suspicion (`expected_min_seq` above the journal head), the restore-proof
record (unreadable: UNAVAILABLE; BLOCK: REFUSED_FENCED), an existing job
(same permit digest, destination, kind and material: EXISTS; changed request:
MISMATCH; tombstone: REFUSED_FENCED),
a CREATE_INTENT without a job (REFUSED_PRIOR_ATTEMPT, blocked), then scope:
company, kind, a valid material payload, a known active service at the
authorised revision in the authorised environment, a known region at the authorised revision, an open
window, and (when required) every other region of the service serving and
healthy. Every refusal writes BLOCK before it answers. Then CREATE_INTENT
is written and the job is recorded in state RUNNING (job row and journal
entry in one transaction) before the process is touched; the process is
restarted; the job's final state (SUCCEEDED or FAILED) is recorded; and
CREATE_DONE is written best-effort. If the database is unreachable when the
outcome is ready, smrestartd keeps retrying that last write in the
background until it lands, so a restart that happened is always recorded;
while it is RUNNING, `sm_lookup` reports the job FOUND with state RUNNING and
the engine keeps the operation UNRESOLVED (no COMMITTED, no capacity
released). A job still RUNNING when smrestartd starts again (it stopped
mid-restart) is recorded FAILED. A failed restart is a
`created` job in state FAILED: it exists, it is not success, and the engine
holds the exposure (MISMATCH) for an operator. A create runs to its end
whether or not the caller is still connected (bounded by its own one-minute
limit), so an engine crash or a dropped connection never leaves a region
stopped without a job.

The engine sends `sm_create` at most once per operation: the settle that
marks the send started is the only one that sends, and a settle that finds
the send already started only looks it up. It does not fence an operation
whose send started less than `engine.Config.SendGrace` ago (default two
minutes), since that create may still be running; after that, a create
that never arrived is fenced as before.

`sm_lookup` reports FOUND for a job (or for an erased job whose CREATE_DONE
survives), FENCED for a tombstone, otherwise NOT_FOUND_NOW. `sm_fence`
blocks and tombstones an absent op_ref, reports EXISTS over a job, and
refuses under restore suspicion. `sm_observe` (observer identity) judges
the job with the kind's comparator. `sm_list_since` is the journal.

## Qualification

`tests/integration/m1_restart_test.go` runs the whole workflow against a
freshly built `smrestartd` with its own PostgreSQL database, real worker
processes, the recovery anchor's destination stream as the restore-proof
record and `tools/lossproxy` in front of the connector:

- `TestM1RestartWorkflowEndToEnd`: action-kind publication, instruction and
  review projection, two concurrent restarts under a one-slot pool (one
  permit, one typed refusal), dispatch, a lost create reply (the job ran
  once, the process changed once, the slot stays held), settlement by lookup
  (no second restart, slot released), the waiting restart proceeds, signed
  execution, observation and control records verified offline, the detail
  view, the duplicate request (EXISTS) and the changed duplicate (MISMATCH),
  the read-only identity, the journal, anchor integrity.
- `TestM1RestartPreconditionsAndRevisions`: other region not serving,
  service and region revisions changed after authorisation, an amendment
  that re-reads them, a closed window, mandate scope, unknown service and
  region, server-owned fields refused, kind and material mismatch, a
  deployment without the kind.
- `TestM1RestartDestinationRestoreNeverRestartsTwice`: the staging
  database restored to before a job whose reply and CREATE_DONE were lost: a
  re-sent create is REFUSED_PRIOR_ATTEMPT, the fence blocks over the prior
  attempt, the operation is HELD, the slot stays unavailable, nothing is
  restarted twice.
- `TestM1RestartEngineRestoreRebuildsFromIntent`: the engine database
  restored to before a committed restart: the anchor's intent (which names
  the kind) rebuilds the dispatch, the job confirms it, the gate resumes.

Run them with the rest of the integration phase:

```bash
STEELMATTER_TEST_ADMIN_URL=... go test -count=1 -tags integration,failpoints -run TestM1Restart ./tests/integration/
```

## Running it by hand

```bash
export SMRESTARTD_ADMIN_URL='postgres://postgres:...@127.0.0.1:5432/postgres?sslmode=disable'
go run ./cmd/smrestartd db-init -name smrestartd        # prints SMRESTARTD_DATABASE_URL
export SMRESTARTD_DATABASE_URL='...'
export SMRESTARTD_ANCHOR_DEST_URL='...'                  # from steelmatter anchor-init
export SMRESTARTD_DESTINATION=synthetic-company          # must equal STEELMATTER_COMPANY_REF
export SMRESTARTD_EXECUTOR_TOKEN=... SMRESTARTD_OBSERVER_TOKEN=... SMRESTARTD_ADMIN_TOKEN=...
export SMRESTARTD_SHARED_WORKER_USER=local-demo-only     # your own services on your own machine; a deployment sets SMRESTARTD_WORKER_USER instead
go run ./cmd/smrestartd serve                            # 127.0.0.1:18080
```

Then define a service with the admin token and point the engine at it:

```bash
curl -sS -H "Authorization: Bearer $SMRESTARTD_ADMIN_TOKEN" -d '{"service":"api","environment":"staging","regions":["east","west"]}' \
  http://127.0.0.1:18080/v1/admin_define_service
```

```bash
STEELMATTER_CONNECTOR=restart STEELMATTER_RESTART_URL=http://127.0.0.1:18080 \
STEELMATTER_RESTART_EXECUTOR_TOKEN=... STEELMATTER_RESTART_OBSERVER_TOKEN=... steelmatter serve
```

## Not covered here

A production orchestrator (Kubernetes, Nomad, a cloud provider's API) needs
its own connector against this profile: the same seven calls, a stable
op_ref-keyed job identity, a documented dedupe horizon, a restore-proof
record outside its own rollback domain, and the duplicate and restore
qualification above before any write is allowed.
