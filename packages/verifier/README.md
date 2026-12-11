# @irontrex/steelmatter-verifier

Standalone verifier for Steelmatter `SM-JWS-ES256-1` evidence. It checks an
evidence bundle against a trust store you supply and reports each dimension
separately. It makes no network calls and needs no engine, database or model
API. Not yet published to npm (`"private": true`).

Node 26.11.0 or later (the repository pin).

## Command line
```bash
steelmatter-verify verify --trust TRUST_STORE.json --bundle EVIDENCE.json \
  [--now RFC3339] [--format text|json] \
  [--fail-on integrity,issuer,profile,linkage,chronology,observation,usability]
```
A report is printed with each dimension separate. The exit status is 0 once a
report is produced, 1 when a dimension named in `--fail-on` is not clean, and
2 for usage or input errors. Selecting `observation` also requires integrity,
issuer trust, valid payloads and complete linkage across the bundle.

## Library
```ts
import { readFileSync } from 'node:fs';
import { loadTrustStore, parseStrict, verifyBundle } from '@irontrex/steelmatter-verifier';

const trust = await loadTrustStore(new Uint8Array(readFileSync('trust-store.json')));
const bundle = parseStrict(new Uint8Array(readFileSync('evidence.json')));
const report = await verifyBundle(bundle, trust);
console.log(report.linkage.status, report.chronology.status);
```
The package also exports the contract primitives the report is built from:
`validate`, `canonicalBytes`, `digest`, `sign`, `verify` and `ContractError`.
Trust anchors are never fetched: a record is trusted only through the trust
store you pass.

## Local build
```bash
cd packages/verifier && npm ci --ignore-scripts && npm run build && npm test
```
`scripts/pack-npm` at the repository root builds the tarball and checks it
installs into an empty project (see [docs/npm-packages.md](../../docs/npm-packages.md)).

Licensed under Apache-2.0; see `LICENSE` and `NOTICE`.

### Audit a completed operation

Run `steelmatter-verify audit --trust trust.json --bundle evidence.json --format json`.
Exit 0 requires trusted signatures, supported records, complete linkage, consistent
chronology and a matching observation. An expired permit can still document a
historical operation. Use `--fail-on usability` to check current permit usability.

### Audit a code merge receipt

A `code.merge` receipt records the exact merge of one reviewed head commit into one
target branch. Its action names the repository, the target branch, the head commit,
the expected base, the merge mode and the required checks and approvals; the closed
schema is `schemas/action.code-merge.schema.json`.

`steelmatter-verify audit` exits 0 for a merge receipt only when, in addition to the
checks above, the bundle carries a signed control record bound to that exact action,
permit and outcome. A changed head commit, branch or repository, a missing or unbound
control record, or an observation that does not show the approved merge exits 1.

The verifier reads the receipt and the trust store only. It does not contact a code
host, and this package contains no connector that performs a merge.
