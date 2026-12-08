# @irontrex/steelmatter-sdk

Typed TypeScript client for the Steelmatter R0 procurement reference API
([`api/openapi.yaml`](../../api/openapi.yaml)). It has no runtime
dependencies and uses the platform `fetch`. Not yet published to npm
(`"private": true`).

Simulation with synthetic data only. The SDK adds no behaviour of its own:
every decision (identity, allowance, permits, admission) is the server's.

## Install (local)
```bash
cd packages/sdk && npm ci --ignore-scripts && npm run build
npm install /path/to/Steelmatter/packages/sdk   # from your project
```
Node 26.11.0 or later (the repository pin).

## Use
```ts
import { SteelmatterClient, SteelmatterApiError, isPermitIssued } from '@irontrex/steelmatter-sdk';

// One client per principal. Tenant, actor and issuer always come from the token.
const issuer = new SteelmatterClient({ baseUrl: 'http://127.0.0.1:8080', token: process.env.ISSUER_TOKEN! });
const agent = new SteelmatterClient({ baseUrl: 'http://127.0.0.1:8080', token: process.env.AGENT_TOKEN! });

const inst = await issuer.createInstruction({
  source_system: 'synthetic-erp', source_record_id: 'po-001', mandate_id,
  proposed_action: { supplier_id: 'supplier-a', delivery_id: 'warehouse-a', currency: 'INR',
    lines: [{ item_id: 'item-a', quantity: 3, unit_price_minor: 20_000_000 }] },
});
const ev = await agent.evaluateAction({ instruction_id: inst.data.instruction_id, action_revision: inst.data.action_revision });
if (isPermitIssued(ev)) {
  const op = await agent.admitOperation({ action: ev.data.action, permit_jws: ev.data.permit_jws });
  console.log(op.created ? 'committed' : 'already committed', op.data.target_ref.order_id);
} else {
  console.log('denied:', ev.data.reason); // a policy denial is a 200 result, not an error
}
```
A complete runnable flow is in [`examples/procurement-flow.ts`](examples/procurement-flow.ts).

`baseUrl` must use `https`, except for loopback hosts (`localhost`, `127.0.0.0/8`, `[::1]`), so a bearer token never crosses a network in clear text; any other `http` URL is refused at construction. Path identifiers must be non-empty and are never `.` or `..` (a `TypeError` before any request), because URL normalisation would send those to a different route.

## Operations
Method names are the OpenAPI `operationId`s; `test/contract.test.ts` keeps them in step.

| Method | Endpoint | Success |
|---|---|---|
| `createMandate(body)` | `POST /v1/mandates` | 201 |
| `revokeMandate(id)` | `POST /v1/mandates/{id}/revoke` | 200 (repeatable) |
| `createInstruction(body)` | `POST /v1/instructions` | 201 new, 200 identical repeat |
| `amendInstruction(id, body)` | `POST /v1/instructions/{id}/revisions` | 201 new, 200 exact retry |
| `evaluateAction(body)` | `POST /v1/actions/evaluate` | 201 issued, 200 existing permit or DENY |
| `simulateAction(body)` | `POST /v1/actions/simulate` | 200 |
| `admitOperation(body)` | `POST /v1/operations` | 201 committed, 200 stored result |
| `getOperation(id)` | `GET /v1/operations/{id}` | 200 |
| `reconcileOperation(id)` | `POST /v1/operations/{id}/reconcile` | 200 (202 reserved for R1) |
| `getEvidence(id)` | `GET /v1/operations/{id}/evidence` | 200 |
| `getAdapterAssurance(id)` | `GET /v1/adapters/{id}/assurance` | 200 |

R1 (dispatch to a real destination, repairs and recovery):

| Method | Endpoint | Success |
|---|---|---|
| `dispatchOperation(body)` | `POST /v1/dispatches` | 201 recorded (PENDING), 200 identical repeat |
| `getDispatch(opRef)` | `GET /v1/dispatches/{op_ref}` | 200 |
| `settleDispatch(opRef)` | `POST /v1/dispatches/{op_ref}/settle` | 200 (repeatable) |
| `recordHeldFinding(opRef, body)` | `POST /v1/dispatches/{op_ref}/findings` | 201 |
| `prepareRepair(opRef, body)` | `POST /v1/dispatches/{op_ref}/repairs` | 201 (COMMIT, RELEASE or ANCHOR_REPAIR; RELEASE needs anchor proof of no create) |
| `reviewRepair(opRef, repairId, body)` | `POST /v1/dispatches/{op_ref}/repairs/{repair_id}/review` | 200 |
| `confirmRepair(opRef, repairId)` | `POST /v1/dispatches/{op_ref}/repairs/{repair_id}/confirm` | 200 (a repeat is 409) |
| `confirmAnchorRepair(opRef, body)` | `POST /v1/dispatches/{op_ref}/anchor-repair` | 200 (`{repair_id}` of a prepared, reviewed ANCHOR_REPAIR; repeatable) |
| `getWriteState()` | `GET /v1/recovery/write-state` | 200 |
| `checkRestore()` | `POST /v1/recovery/check` | 200 |
| `reconcileRestore()` | `POST /v1/recovery/reconcile` | 200 (repeatable) |
| `resumeWrites()` | `POST /v1/recovery/resume` | 200 (`passed` false when the gate fails) |
| `recordApproval(instructionId, body)` | `POST /v1/instructions/{instruction_id}/approvals` | 201 (one decision per call; T17–T19) |

Module 1 read projections for Module 2 (engineering build §5A). Read-only; advertised actions and commands are a convenience and every mutation endpoint rechecks eligibility:

| Method | Endpoint | Success |
|---|---|---|
| `reviewInstruction(instructionId)` | `GET /v1/instructions/{instruction_id}/review` | 200 (entitled approver, mandate owner, entitled issuer or assigned actor; observers 403) |
| `getDispatchDetail(opRef)` | `GET /v1/dispatches/{op_ref}/detail` | 200 (observer or operator; missing evidence is listed in `omitted_evidence`) |
| `listDispatches(query?)` | `GET /v1/dispatches?execution=&limit=&cursor=` | 200 (newest first; pass `next_cursor` back with the same filter) |

Module 1 policy and assessments (engineering build §5B). The route is the deployment's destination audience; the producer is the `ASSESSOR` principal kind only:

| Method | Endpoint | Success |
|---|---|---|
| `publishPolicy(body)` | `POST /v1/policies` | 201 published, 200 repeat of the active publication (409 `REVISION_STALE` on a stale `expected_revision`) |
| `getPolicy(routeId)` | `GET /v1/policies/{route_id}` | 200 (owner, operator, observer or assessor; 404 when none is active) |
| `submitAssessment(body)` | `POST /v1/assessments` | 201 recorded, 200 same content (409 `ASSESSMENT_CONFLICT` for the same ID with other content) |
| `getAssessment(assessmentId)` | `GET /v1/assessments/{assessment_id}` | 200 (owner, operator, observer or assessor; a SHADOW finding is readable and never applied; 404 for another tenant's or an unknown ID) |

Module 1 delegated grants (engineering build §5C). The mandate stays the financial owner; a grant only narrows:

| Method | Endpoint | Success |
|---|---|---|
| `createGrant(mandateId, body)` | `POST /v1/mandates/{mandate_id}/grants` | 201 created, 200 same request (422 `GRANT_SCOPE_EXCEEDS_PARENT` when it would widen; 409 `GRANT_REQUEST_CONFLICT` or `REVISION_STALE`) |
| `getGrant(grantId)` | `GET /v1/grants/{grant_id}` | 200 (owner, operator or observer: lineage root first and the effective scope) |
| `revokeGrant(grantId)` | `POST /v1/grants/{grant_id}/revoke` | 200 (repeatable; revokes every descendant, releases unused reservations, lists in-flight work) |

An instruction placed under a grant names it with `grant_id` on `createInstruction`; evaluation and admission deny `CEILING_EXCEEDED` above the lineage's per-operation ceiling and `AUTHORITY_REVOKED` once any ancestor is revoked.

Module 1 typed resource pools (engineering build §5D). The mandate buckets stay the monetary source; a pool is a further finite dimension that bound mandates or grant subtrees share:

| Method | Endpoint | Success |
|---|---|---|
| `createPool(body)` | `POST /v1/pools` | 201 created, 200 same definition (409 `POOL_REQUEST_CONFLICT` for another definition under the same id) |
| `getPool(poolId)` | `GET /v1/pools/{pool_id}` | 200 (owner, operator or observer: held, consumed and available in the pool's unit) |
| `adjustPool(poolId, body)` | `POST /v1/pools/{pool_id}/adjustments` | 201 applied, 200 same adjustment (409 `CAPACITY_BELOW_EXPOSURE` for a decrease below exposure, `REVISION_STALE` for a stale expected revision) |

CAPACITY pools (INR) are held at issuance, consumed on the settled effect and released only on proven no effect or a pre-admission release; SLOTS pools hold one slot until a proven end; WINDOW pools count admissions and never refund. A pool that cannot admit is `CAPACITY_EXHAUSTED` (a DENY reason at evaluation, 403 at admission).

Module 1 action kinds (engineering build §5E): `listActionKinds()` → `GET /v1/action-kinds` lists every registered kind (today `purchase_order.issue` and `service.restart`) with its material-field catalogue, capability profile, resource policy and this deployment's qualification: `QUALIFIED` and `enabled` for the kind the deployment executes, `OBSERVE_ONLY` for a kind it only reads back, otherwise `NOT_QUALIFIED`. A purchasing deployment executes `purchase_order.issue`; a deployment started with `STEELMATTER_CONNECTOR=restart` executes only `service.restart`, through the restart connector and the staging destination in [the service-restart quickstart](../../docs/service-restart-quickstart.md). A kind named in a request never adds a route.

An approval that satisfies a policy review obligation sends the `review_token` from the review view's `policy` section with `recordApproval`; a bare approval is recorded but never satisfies the obligation, and evaluation then denies `APPROVAL_REQUIRED`. A policy denial is `POLICY_DENIED` (a DENY reason at evaluation, 403 at admission) with the typed reasons in the message.

Every method returns `ApiResponse<T>`: `{ status, created, requestId, attempts, data }`.
`created` is true exactly for HTTP 201.

## Errors
- `SteelmatterApiError`: the server's error envelope, only when the status is one the OpenAPI document lists for that operation, `error_code` is a known `ErrorCode`, and the status is the one that code is sent with (`ERROR_STATUS`, from `core/httpapi/codes.go`). `code` (closed `ErrorCode` union), `status`, `requestId`, `retryable` (429/503), `operationId` (look the operation up), `retryAfterMs` (429).
- `SteelmatterTransportError`: no response (connection failure or `timedOut`).
- `SteelmatterResponseError`: a reply outside the contract: non-JSON, a status the operation does not document (for example 409 from `getOperation`, or 418 or 502 from anything), an unknown `error_code`, a status/code mismatch (for example 404 + `RATE_LIMITED`), a redirect, or a body over 16 MiB. It is never retried.

## Timeouts and retries
- Per-attempt timeout `timeoutMs`, default 65 s (beyond the server's 60 s request deadline, so the client does not give up while the server may still commit). Pass `signal` to cancel.
- Retries (`retry: { maxAttempts: 3, baseDelayMs: 100, maxDelayMs: 2000, maxRetryAfterMs: 30000 }`, or `retry: false`): exponential backoff with jitter; 429 waits for `Retry-After`.
- What is retried follows document 03. Every endpoint except mandate creation is safe to repeat (identical retries return the existing result with the same identities), so 429, 503 and transport failures are retried. `createMandate` has no idempotency key and is retried only after 429, which the server returns before reading the body; after a 503 or a lost connection, check before creating another.
- Redirects are refused (a `SteelmatterResponseError`, not retried) so the bearer token only reaches the configured origin.
- If a custom `fetch` returns a body whose `cancel()` throws, rejects or never settles, an oversized response is still a `SteelmatterResponseError` and is not retried.
- Responses are capped at 16 MiB. The body is streamed and the download is cancelled as soon as the cap is passed, so a server that streams without (or with a false) `Content-Length` cannot make the client buffer an unbounded body. An oversized response is a `SteelmatterResponseError` and is not retried.

## Evidence
`getEvidence` returns records exactly as signed, without trust anchors. Verify them offline with
`@irontrex/steelmatter-verifier` and your own trust store; do not treat the `evidence` or `links` fields as proof.

## Helpers
`isPermitIssued` / `isDenied` (narrow `evaluateAction` results), `amountMinor(lines)` (checked integer total),
`formatINR(paise)` (`100000000` → `INR 10,00,000`).

## Tests
```bash
npm test              # unit, contract, type and installed-package tests (no server)
npm run typecheck     # strict tsc over src, tests and examples
```
The live test (`test/live/integration.live.ts`) drives all 11 operations against the real service and
PostgreSQL; it runs from Go: `go test -tags integration,failpoints -run '^TestSDK' ./tests/integration`.
