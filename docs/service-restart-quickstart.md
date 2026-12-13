# Service-restart quickstart (developer preview)

Connect a service you control to Steelmatter and watch three things happen:
an approval that is changed after the fact restarts nothing, a restart whose
reply is lost still happens exactly once, and an operation whose outcome
cannot be read is held instead of guessed. The restart counts come from a
log your service writes itself; the signed evidence is checked offline with
`steelmatter-verify audit`.

You do not install Odoo, you do not send purchase-order fields, and you do
not edit or rebuild anything under `core/`. Everything runs on your machine
with synthetic keys and disposable databases.

## Requirements

Go 1.27.4, Node 26.11.0, PostgreSQL 17.10 (pinned in `versions.env`), `bash`
and `curl`. No local PostgreSQL? With Docker running, `scripts/dev-postgres`
starts the pinned image. Run its printed export in the same terminal. It sets
`STEELMATTER_TEST_ADMIN_URL`. The restart example needs the same disposable
database under a different variable name.

## 1. Run it with the bundled service

From the repository root, after the export above, run the following. If
you already set `STEELMATTER_ADMIN_URL` for your own disposable PostgreSQL
instance, skip the first line.

```bash
export STEELMATTER_ADMIN_URL="${STEELMATTER_TEST_ADMIN_URL:?Run the export printed by scripts/dev-postgres first}"
(cd packages/verifier && npm ci --ignore-scripts)
scripts/restart-quickstart
```

The script builds release binaries, creates a Steelmatter database, a
recovery anchor and the destination's own database, starts everything on
loopback ports, runs the scenarios below against
`examples/service-restart/services/hello-service`, audits the evidence and
drops the databases. The bundled `other-service` is defined beside it
(regions `north` and `south`) as the target of the wrong-service attempt. `RESTART_KEEP=1` keeps them. Logs and evidence stay in
the `.local/restart_<stamp>/` directory it prints; the report is
`.out/restart-quickstart.json`.

## 2. Connect a second service you control

A service is any executable. Put it in a directory of your own, outside this
repository, under the name you want Steelmatter to know it by. It must:

1. listen on a loopback port of its choice and print `port=N` on stdout;
2. answer `GET /healthz` with status 200 once it is ready;
3. exit on `SIGTERM`;
4. for this quickstart's count, append one line to
   `$SMRESTART_EVIDENCE_DIR/$SMRESTART_SERVICE.$SMRESTART_REGION.starts`
   each time it starts. That file is your service's own record.

It is started with `SMRESTART_SERVICE` and `SMRESTART_REGION` in its
environment, once per region (the quickstart uses `east` and `west`). It
does not inherit the destination's tokens or database URLs, or any
Steelmatter setting: besides those two it gets only `PATH`, `HOME`,
`TMPDIR`, `LANG`, `LC_ALL`, `TZ`, `SMRESTART_SERVICES_DIR` and
`SMRESTART_EVIDENCE_DIR`. A complete example:

```bash
mkdir -p ~/my-services
cat > ~/my-services/billing-worker <<'JS'
#!/usr/bin/env node
const fs = require('node:fs');
const http = require('node:http');
const { SMRESTART_SERVICE: service, SMRESTART_REGION: region, SMRESTART_EVIDENCE_DIR: dir } = process.env;
fs.appendFileSync(`${dir}/${service}.${region}.starts`, `${process.pid} ${new Date().toISOString()}\n`);
const server = http.createServer((req, res) => {
  res.writeHead(req.url === '/healthz' ? 200 : 404).end();
});
server.listen(0, '127.0.0.1', () => console.log(`port=${server.address().port}`));
process.on('SIGTERM', () => server.close(() => process.exit(0)));
JS
chmod +x ~/my-services/billing-worker

SMRESTART_SERVICES_DIR=~/my-services RESTART_SERVICE=billing-worker scripts/restart-quickstart
```

The bundled `hello-service` stays defined as a second target (regions
`north` and `south`), so the wrong-target scenario also tries to redirect
your approval to it.

## What the run shows

| Scenario | What the agent does | What you should see |
|---|---|---|
| Changed target | A restart of `SERVICE/east` is approved. The agent submits the same permit for `SERVICE/west`, and for another service. | Both are refused. Every service's own log shows **0** restarts. |
| Lost reply, then retry | The approved restart is dispatched. The destination restarts the process, but its reply is dropped and it cannot be asked again yet. The agent retries. | The operation is `UNRESOLVED`, the retry returns the same operation, the capacity slot stays held and a second restart is refused. When the destination can be read again the operation becomes `COMMITTED`. Your service's log shows exactly **1** restart. |
| Outcome unknown | A restart is dispatched but the request never arrives, and the destination cannot be read or fenced. | The operation stays `UNRESOLVED` however often it is settled: the slot stays held, further restarts are refused, nothing is sent again, and your service's log shows **0** restarts for it. |

The audit lines at the end are the offline check:

```bash
node packages/verifier/src/cli.ts audit --trust .local/restart_<stamp>/keys/trust-store.json \
  --bundle .local/restart_<stamp>/out/lost-reply-evidence.json --format json
```

It exits 0 for the committed restart (trusted signatures, complete linkage,
consistent chronology, a matching observation) and 1 for the held operation,
which has no execution or observation record yet.

## How it is wired

```
agent ──HTTP──> steelmatter serve ──restart route──> smlossproxy ──> smrestartd ──worker──> your service
                 (STEELMATTER_CONNECTOR=restart)      (drops replies    (one process per     (your executable)
                                                       on request)       service and region)
```

- `cmd/smrestartd` is a disposable restart destination. It starts each
  service through `SMRESTARTD_WORKER_BIN`; the quickstart sets that to
  `examples/service-restart/worker`, which finds your executable by name.
  See [destinations/restart/README.md](../destinations/restart/README.md).
- The quickstart runs your services as your own user
  (`SMRESTARTD_SHARED_WORKER_USER=local-demo-only`), so a service could read
  smrestartd's tokens and the keys in the quickstart directory. Only run
  your own services with it. A real deployment sets
  `SMRESTARTD_WORKER_USER` to a separate account; see the restart README.
- `cmd/smrestartdemo` is the client. It uses the public HTTP API
  (`/v1/mandates`, `/v1/instructions` with `"kind": "service.restart"`,
  `/v1/actions/evaluate`, `/v1/dispatches`, `/v1/operations/{id}/evidence`).
- `cmd/smlossproxy` sits between the two so a reply can be dropped.

## Limits of this preview

- **Field names in the signed mandate.** The version 1 mandate names the
  authorised service in `supplier_ids` and its regions in `delivery_ids`,
  and carries `currency` and `limit_minor` although a restart moves no
  money. `smrestartdemo` fills these in; you never type them. They are
  visible in the evidence bundle.
- **Route identifier.** The engine serves one route, named
  `synthetic-procurement`, whatever the action kind.
- **Region names.** The engine resolves a region by name alone, so on one
  destination a region name can belong to only one service.
- **One action kind.** A deployment started with
  `STEELMATTER_CONNECTOR=restart` enables only `service.restart`. Adding a
  different kind of action still means a kind, schema and route in `core/`.
- **The destination is a staging stand-in.** `smrestartd` restarts local
  processes. A real orchestrator needs its own connector that speaks the
  same calls and keeps a restore-proof record; see the destination README.
- **Hold, not HELD.** In both unresolved scenarios the engine's state is
  `UNRESOLVED`: exposure stays reserved and nothing is re-sent. The separate
  `HELD` state is reached when a block is written over an earlier attempt
  (for example after a destination restore), which this quickstart does not
  stage; `tests/integration/m1_restart_test.go` does.
