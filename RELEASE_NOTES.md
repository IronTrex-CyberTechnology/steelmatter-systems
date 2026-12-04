# IronTrex Steelmatter Systems R1

R1 is the first public implementation of Steelmatter’s action safety runtime. It binds approval to an exact change, reserves shared capacity, and verifies the recorded outcome after a lost reply. The reference connector exercises those controls against Odoo 18 purchasing.

## Release direction

The next planned publication is the open-source core of Module 1. IronTrex offers customer-specific integration, staging qualification, managed deployment and support separately. The checks below apply to the published R1 build.

## Approval withdrawal at dispatch

Earlier R1 revisions could accept a purchase after an approver withdrew approval. A permit issued before withdrawal was sufficient to reach dispatch. This revision rechecks approval inside the transaction that commits dispatch.

| Which transaction commits first? | Result |
|---|---|
| Withdrawal | Dispatch returns HTTP 403. Odoo creates zero orders. An outstanding reservation follows its normal expiry and release rules. |
| Dispatch | A later withdrawal returns HTTP 409. Steelmatter tracks the admitted operation through settlement or recovery. In the tested successful purchase, Odoo recorded exactly one order. |

For an evaluation that relies on withdrawal, use the corrected engine and repeat both cases on the target installation before enabling the protected route. The [2 November Odoo CI run](https://github.com/IronTrex-CyberTechnology/steelmatter-systems/actions/runs/41380213055) covers the correction on source `8240c95`. Its [clean-install and bundle checks](https://github.com/IronTrex-CyberTechnology/steelmatter-systems/actions/runs/41380307758) cover the same revision. Each release archive identifies its own source commit and file checksums.

## Purchasing access

Install `steelmatter_coverage` on a clone to inventory purchasing routes, rights and known bypasses. It takes a configuration snapshot on request and installs no purchase-write hooks. On a separate enforcement installation, a designated manual buyer can create, edit and confirm ordinary orders. The guard prevents that buyer from changing a protected order or moving its lines. [Installation and coverage guide](docs/odoo-purchasing-coverage.md)

## R1 deployment

The R1 sandbox runs on isolated infrastructure with synthetic data. For production integration, deployment architecture and support options, contact [IronTrex Commercial](https://www.irontrex.com/contact).

## Included behaviour

- Owner-issued mandates, shared INR allowances, versioned instructions and exact-action permits.
- Odoo 18 integration with protected supplier, delivery, quantity, unit and tax details.
- Retry-safe operation references and held budget for uncertain outcomes; settlement after destination verification.
- Recovery anchoring, restore detection, reconciliation and gated resumption of writes.
- Human approval separation, tenant isolation, restricted runtime database credentials and one active backend.
- Signed execution and observation evidence with offline verification, a typed HTTP SDK and recorded browser playback.

The R0 quickstart remains a synthetic workflow. The browser demo replays pinned R0 scenarios; it is not a live demonstration of Odoo purchases. MCP purchase creation is outside the R1 rollout scope.

## Verification boundary

The functional baseline independently retested by QA is `9514149aa13e86a20f07e3d57b12947859448a6e`. Demo and packaging changes are based on `69b8c34377096a63e9fc3fe8ae7a9c5749934b03`.

The public R1 main-branch source at `f8b6ebe26c845c4990959b7abbeec8ae58345dd9` passed [CI on 31 October 2026](https://github.com/IronTrex-CyberTechnology/steelmatter-systems/actions/runs/41196339479): 527 required identities, 1,194 passing test records across seven phases, 41 passing mapped acceptance cases, and 22 passing records in the separate real-Odoo suite. The source-export build and Go tests also passed. [Validation evidence](docs/validation.md) gives the breakdown and measurement limits. These numbers describe that exact source; use each subsequent commit's own workflow results and source manifest when publishing it.

`scripts/ci` runs the active `r1-engine` gate: 527 required test identities across seven phases. Real-Odoo integration is a separate gate in the CI workflow. Required test identities, executed assertions and QA acceptance cases must not be described as interchangeable totals.

The release bundle includes a `COMMIT` file, `MANIFEST.sha256`, `SHA256SUMS` and `AUDIT.txt`. The demo reports the source commit and identifies the recording commit separately. Only the reviewed files in `ci/public-export-files.txt` enter the source bundle.

## Supported evaluation scope and accepted limits

- One tenant, one Odoo company, one active backend; INR integer paise.
- Start deployment evaluation in observe-only mode. Enabling external purchases requires an explicit rollout decision and the documented configuration.
- Database owners and privileged administrators remain trusted. Runtime role restrictions do not claim protection from a compromised database administrator.
- Observer-only database outages can delay observation after reconnection. QA reproduced approximately 80 seconds before eventual MATCH in one test; this is an accepted operational delay, not a fixed defect or a guaranteed maximum.
- Recovery from historical pre-fix anchored revision conflicts is not covered by the fresh-deployment qualification. Read the recovery procedures before restoring existing data.
- Apache-2.0 source distribution; npm packages remain private.

The old R0-only descriptions and accepted aggregator limitations are superseded for this candidate. Current aggregator regression checks cover stale, duplicate, missing, skipped and failed results. Do not reuse or concatenate old phase outputs as release evidence.

Follow [the quickstart](docs/quickstart.md), [R1 decisions](docs/r1-decisions.md), and [recovery operations](docs/r1-recovery-operations.md). QA-owner approval and release-owner approval remain separate records tied to the final candidate.
