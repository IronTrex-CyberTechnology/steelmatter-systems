# Steelmatter by IronTrex

**Open-source execution control for AI agents.** Steelmatter checks a proposed action against its approval, reserves shared capacity and records the result reported by the destination. If an agent retries after losing a reply, the service can look up the original operation before another change is made.

[How execution control works](https://steelmatter.systems/platform/) · [Run the restart example](docs/service-restart-quickstart.md) · [Inspect the test results](https://steelmatter.systems/developers/#benchmark)

| What you want to check | Where to start |
| --- | --- |
| Can an agent change the approved service or region? | [Test the approval and retry path](docs/service-restart-quickstart.md) |
| Can two agents reserve more than their shared budget? | [Run the concurrent allowance tests](#test-a-shared-spending-limit) |
| Can a reviewer verify a result offline? | [Read the signed evidence guide](docs/evidence.md) |
| What can the MCP adapter do? | [See the five tools in the local purchasing example](adapters/mcp/README.md) |

**Open source · Apache-2.0.** Run the R1 engine, TypeScript SDK, MCP adapter, recovery tools and offline evidence verifier. [Try a local service restart](docs/service-restart-quickstart.md).
**IronTrex Enterprise.** Bring a workflow to IronTrex for connector integration, staging qualification, managed deployment and ongoing recovery support. [Discuss a deployment](https://www.irontrex.com/steelmatter?interest=enterprise#evaluation-request).

## Try it: connect a service you control

The fastest way to see the controls work is the service-restart developer preview. It needs Go, Node and PostgreSQL (pinned in [versions.env](versions.env)); it needs no Odoo, and nothing under `core/` is edited.

With Docker running, start a disposable database from the repository root.

```bash
# Start the disposable Docker database. Run its printed export in this shell.
scripts/dev-postgres
```

Then run the following in the same terminal. If you already have a disposable PostgreSQL instance, set `STEELMATTER_ADMIN_URL` to its admin connection URL instead of using the first line.

```bash
export STEELMATTER_ADMIN_URL="${STEELMATTER_TEST_ADMIN_URL:?Run the export printed by scripts/dev-postgres first}"
(cd packages/verifier && npm ci --ignore-scripts)
scripts/restart-quickstart
```

The script starts Steelmatter, a disposable restart destination and a small service, then drives three scenarios and audits the signed evidence offline. Restarts are counted from a log the service writes itself, not from anything Steelmatter stores. Measured on this build, with the bundled service and with a second service kept outside the repository:

| What the agent did | Restarts counted by the service |
| --- | --- |
| Changed the approved target (another region, another service) after approval | **0**: both submissions were refused |
| Sent the approved restart, lost the reply, then retried | **exactly 1**: the operation stayed `UNRESOLVED` until the destination could be read, then `COMMITTED` |

`steelmatter-verify audit` exits 0 for the committed restart and 1 for an operation whose outcome is still unknown. The `steelmatter-ci` check repeats the run against a second service on every change. To use a service of your own, and for the limits of this preview, see [docs/service-restart-quickstart.md](docs/service-restart-quickstart.md) and the [release notes](RELEASE_NOTES.md).

Purchasing remains the business example: the R1 reference runs the same controls against Odoo 18 purchase orders, where an approval binds exact order terms, agents share a spending limit and a lost reply resolves to a single order. Start with the [purchasing quickstart](docs/quickstart.md).

## Test a shared spending limit

With the disposable database running and `STEELMATTER_TEST_ADMIN_URL` set by the printed export, run both [allowance tests](tests/integration/capacity_test.go) ten times.

```bash
go test -v -tags integration,failpoints -count=10 \
  -run '^Test(T01ConcurrentAllowance|T02LoadContentionFaultFree)$' ./tests/integration
```

- **Two agents.** Each requests ₹6 lakh against one ₹10 lakh limit. One permit is issued and ₹4 lakh remains available.
- **One agent, 100 simultaneous requests.** Each requests ₹1 lakh against ₹10 lakh. Ten permits are issued and 90 requests are denied. The test checks the ledger and counts the active reservations.

Look for a pass on both named tests in each run. A skipped test is inconclusive. These synthetic tests measure reservations before execution. They move no money and do not measure production latency.

## Module 1 · Protected Agent Actions

**What happens when the release agent loses the deploy response?** In the deployment sandbox, the team approves revision A for a specific service. The agent submits revision B and Steelmatter refuses it before dispatch. It then deploys A, but the reply is lost. The rollout slot stays reserved. Steelmatter checks the running revision and rollout count at the destination, confirms that A ran once, and releases the slot once. The operator can see which revision was approved, which ran, and what evidence closed the operation.

| Workflow | What the control protects | Evidence scope |
| --- | --- | --- |
| Software deployment and service restart | Approved revision or service target, reserved rollout capacity and the outcome after a timeout | Engineering sandboxes |
| Code merge and confidential file delivery | Reviewed commit and target branch, or exact file version and recipient | Local Git and file-delivery sandboxes |
| AI spending and billing credits | Shared allowance or exact credit amount, with one business operation across retries | Sandbox accounting. External provider settlement requires separate qualification |
| Credential rotation | The intended credential, replacement and observed cutover | Staging sandbox |
| Purchasing | Approved order terms, shared spending capacity and recovery of a single order after a lost reply | Runnable public R1 reference with a separate destination test suite |

The public download is the R1 developer preview. The deployment example and other engineering sandboxes illustrate the wider Module 1 build. Enterprise qualification applies to the named workflow, connector version and customer environment tested.

## Verified results

The [31 October 2026 main-branch CI run](https://github.com/IronTrex-CyberTechnology/steelmatter-systems/actions/runs/41196339479) passed on source commit `f8b6ebe26c845c4990959b7abbeec8ae58345dd9`:

| Evidence | Result |
|---|---|
| Required test identities | **527 passed** across seven phases |
| Executed test records in those phases, including subtests | **1,194 passed; zero failed or skipped** |
| Mapped acceptance cases | **41 passed; three cases outside the R1 gate** |
| Separate real-Odoo execution and recovery suite | **22 passed test records** |
| Public source export | **Independent build and Go tests passed** |

Coverage includes concurrent budget contention, replay and tampering, process crashes, lost responses, approval drift, destination changes and restore recovery. These are correctness and recovery results. See [validation evidence and measurement scope](docs/validation.md) for the test breakdown, reproducible entry points and performance limits.

## Deployment scope

The R1 sandbox uses synthetic data on isolated infrastructure with one tenant, one Odoo company and one active backend. Amounts are recorded in integer paise (INR). Start external integration evaluation in observe-only mode. See [R1 configuration and security controls](docs/r1-decisions.md) and [release notes](RELEASE_NOTES.md).

The local quickstart uses the R0 synthetic destination. The R1 sandbox exercises external Odoo execution separately. Use the R1 sandbox for purchase creation. The [MCP adapter](adapters/mcp/README.md) exposes action evaluation and operation admission.

The service is written in Go ([ADR-001](docs/adr/ADR-001-go-service.md)). Start with the synthetic [quickstart](docs/quickstart.md), then follow its R1 sandbox section. Review the [R1 architecture and deployment scope](docs/r1-decisions.md) and [recovery procedures](docs/r1-recovery-operations.md) before configuring an external destination.

## Status
- **Contracts:** [docs/contracts/I02-contract.md](docs/contracts/I02-contract.md) covers strict JSON input, payload validation, RFC 8785 digests, SM-JWS-ES256-1 signing, Go/TypeScript golden vectors, the closed OpenAPI spec and the PostgreSQL locking prototype.
- **I03–I06 core transactions:** transactional budget accounting, exact-action admission and crash recovery; see [docs/engine.md](docs/engine.md). The R0 baseline includes 40 integration scenarios covering T01–T16, T20, T22, T23, T27, T28 and T39–T41, including real process-crash tests. The active R1 gate extends this baseline.
- **I07 evidence:** read-only observer, signed execution and observation records, evidence export and reconcile, and the standalone TypeScript verifier and CLI; see [docs/evidence.md](docs/evidence.md).
- **I08 demo:** `scripts/demo` runs the flagship, stale-supplier, lost-response and agent-injection scenarios from a clean state; see [docs/quickstart.md](docs/quickstart.md). `scripts/ci` also writes the 31-case regression report to `.out/sprint-day4-report.md`.
- **SDK:** `packages/sdk` is a typed client for the R0 and R1 HTTP APIs, with timeouts and contract-aware retries; see [packages/sdk/README.md](packages/sdk/README.md). 
- **MCP adapter:** `adapters/mcp` is a thin stdio MCP server forwarding authenticated calls through the SDK; the service enforces assigned-actor execution and ADR-002 read access; see [adapters/mcp/README.md](adapters/mcp/README.md).
- **Evidence replay:** replay a recorded execution trace and verify its signed evidence in your browser; see [demo/README.md](demo/README.md).
- **Acceptance reporting:** the active `r1-engine` gate is defined in [ci/required.json](ci/required.json). It requires 534 test identities across seven phases, including the five `service.restart` destination tests. The separate real-Odoo gate runs external execution and recovery scenarios. Required identities, executed assertions and independent QA cases are different counts; report them separately.
- **Distribution:** Apache-2.0 source. The TypeScript SDK, verifier and MCP adapter ship as source for local workspace builds. See [RELEASE_NOTES.md](RELEASE_NOTES.md) for the supported scope.

## Requirements
Pinned in [versions.env](versions.env): Go 1.27.4, PostgreSQL 17.10, Node 26.11.0. Library pins are in `go.mod` and `packages/verifier/package-lock.json`.

## Quick start
Full walkthrough: [docs/quickstart.md](docs/quickstart.md).
```bash
export STEELMATTER_ADMIN_URL='postgres://USER@localhost:5432/postgres?sslmode=disable'
scripts/bootstrap                       # verify tools, modules; generate synthetic keys
(cd packages/verifier && npm ci --ignore-scripts)
DEMO_SCENARIO=flagship scripts/demo      # protected synthetic action and offline evidence verification
export STEELMATTER_TEST_ADMIN_URL="$STEELMATTER_ADMIN_URL"
scripts/ci                              # all test phases, aggregate gate and acceptance report
```
No local PostgreSQL? With Docker running, `scripts/dev-postgres` starts the pinned image and prints the URL to export.

The admin URL needs `CREATEDB` and `CREATEROLE`. Each integration test creates its own database (`sm_test_<random>`) plus executor and observer login roles, then drops them. Set `STEELMATTER_TEST_KEEP_DB=1` to keep the database for inspection.

## Commands
| Command | Purpose |
|---|---|
| `scripts/bootstrap` | Check pinned tools, verify modules, generate synthetic keys; with `STEELMATTER_ADMIN_URL`, also create `steelmatter_dev` and write `.local/dev.env` |
| `scripts/test-unit` | Unit tests (no DB) → `.out/unit.json` |
| `scripts/test-integration` | Real-PostgreSQL tests → `.out/integration.json` |
| `scripts/test-conformance` | Golden vectors, packet negatives and Go↔TypeScript fresh signatures → `.out/conformance.json` |
| `scripts/test-verifier` | TypeScript verifier against the same vectors → `.out/verifier.json` |
| `scripts/test-mcp` | Thin MCP adapter: typecheck, build, protocol, tool and stdio tests → `.out/mcp.json` (the live agent test runs in the integration phase) |
| `scripts/test-sdk` | TypeScript SDK: strict typecheck, unit, contract and installed-package tests → `.out/sdk.json` (live SDK tests run in the integration phase) |
| `go run ./cmd/smvectors` | Regenerate `fixtures/vectors/golden-v1.json` (a reviewed contract change) |
| `scripts/ci` | All phases required by the active stage, then the aggregate gate → `.out/results.json` |
| `node packages/verifier/src/cli.ts verify --trust T --bundle B` | Verify an evidence bundle offline (see [docs/evidence.md](docs/evidence.md)) |
| `scripts/demo` | One-command demonstration from a clean state |
| `scripts/restart-quickstart` | Service-restart quickstart from a clean state: your own disposable service, a changed target, a lost reply and the offline audit → `.out/restart-quickstart.json` |
| `node packages/verifier/src/cli.ts audit --trust T --bundle B` | Audit a completed operation offline: exit 0 only for trusted, linked, chronologically consistent evidence with a matching observation |
| `go run ./cmd/smdemo setup\|run\|reset` | Demo client against a running service |
| `go run ./cmd/smci report` | Stage checkpoint report (default `sprint-day4`) |
| `scripts/package` | Build `steelmatter` and `smkeys` into `dist/` with SHA-256 sums |
| `scripts/env-check` | Probe the isolated runner for D04–D06 |
| `go run ./cmd/steelmatter serve` | Run the API and workers (see [docs/engine.md](docs/engine.md) for configuration) |
| `go run ./cmd/steelmatter principal-add -id ID -kind KIND` | Create a synthetic principal and print its token once (`STEELMATTER_DB_ADMIN_URL`) |

## CI gate
`steelmatter-ci` is the single required check. [`ci/required.json`](ci/required.json) defines the stages:
- **I01**: foundation.
- **I02**: contracts.
- **I03-I06**: core transactions.
- **I07**: evidence.
- **I08**: the 340-check implementation baseline.
- **31-case regression checkpoint** (`sprint-day4`).
- **full-R0**: the retained R0 acceptance stage.
- **r1-engine**: the active stage, including R1 execution, recovery and demo provenance checks.

The gate fails when a required phase is missing, any test fails, is skipped or doesn't finish, a required test is absent, or a required case is not PASS. Every one of the 44 catalogue cases appears in the report. A case is PASS only when its mapping is marked complete and every mapped test passed.

## Layout
```
cmd/                 steelmatter (service), smkeys (synthetic keys), smci (CI gate), smvectors (golden vectors),
                     smrestartd (disposable restart destination), smrestartdemo (restart quickstart client), smlossproxy (lost-reply proxy)
core/                engine packages: contract (parser, payloads, canonical, JWS), db (roles, migrations),
                     dbtest (harness), keys (trust store), httpapi (error catalogue), server
api/                 openapi.yaml (closed OpenAPI 3.1) and its consistency tests
schemas/             the five payload JSON Schemas (packet, unchanged)
packages/verifier/   standalone TypeScript verifier (@irontrex/steelmatter-verifier, private)
packages/sdk/        typed TypeScript API client (@irontrex/steelmatter-sdk, private); see its README
adapters/mcp/        thin MCP adapter for an actor agent over stdio (@irontrex/steelmatter-mcp, private)
destinations/        odoo (R1 sandbox and module), restart (disposable restart destination)
examples/            procurement (R0 reference client), service-restart (worker launcher and example service)
fixtures/            packet examples and golden vectors
prototypes/locking/  I02 locking prototype (PROTOTYPE, not product)
tests/conformance/   cross-language conformance suite
tools/ciagg          aggregate gate logic
ci/                  required results per stage, acceptance catalogue
scripts/             entry points
docs/                public technical docs, ADRs and contracts
```

## Licence
Steelmatter is distributed under the unmodified [Apache License 2.0](LICENSE), [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md). Names and marks are governed by Apache-2.0 section 6.
