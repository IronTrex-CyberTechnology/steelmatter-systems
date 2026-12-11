// Offline verification of a code.merge receipt: the exact merge of one
// reviewed head commit into one target branch. Every receipt here is built
// and signed in the test with a fresh synthetic key; nothing is read from a
// code host, and no network call is made.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateKeyPair, exportJWK, calculateJwkThumbprint } from 'jose';
import { verifyBundle, loadTrustStore, sign, digest, canonicalBytes, validate, actionKindOf, ACTION_KINDS, type SignedKind } from '../src/index.ts';
import { kindAvailable } from '../src/payloads.ts';

const pair = await generateKeyPair('ES256', { extractable: true });
const jwk = await exportJWK(pair.publicKey);
const kid = await calculateJwkThumbprint(jwk, 'sha256');
const trustStore = { trust_store_version: '1', keys: [{ kid, name: 'code-merge-test', alg: 'ES256', synthetic: true,
  purposes: ['SM-MANDATE+JWS', 'SM-PERMIT+JWS', 'SM-EXECUTION+JWS', 'SM-OBSERVATION+JWS', 'SM-CONTROL+JWS'], created_at: '2026-01-01T00:00:00Z',
  jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } }] };
const trust = await loadTrustStore(trustStore as any);
const bytes = (p: unknown) => new TextEncoder().encode(JSON.stringify(p));
const base = { schema_version: '1', crypto_profile: 'SM-JWS-ES256-1' };
const ids = { tenant_id: 'synthetic-org', instruction_id: 'inst-merge-001' };
const HEAD = '1111111111111111111111111111111111111111';
const BASE = '2222222222222222222222222222222222222222';
const MERGED = '3333333333333333333333333333333333333333';
const SIGNED: SignedKind[] = ['mandate', 'permit', 'execution', 'observation', 'control'];

interface Parts { action: any; mandate: any; permit: any; execution: any; observation: any; control: any }
/** Options: `alter` changes payloads before they are linked and signed; `afterLink` changes them after linking, so a stale link is signed as it stands. */
async function receipt(opts: { alter?: (p: Parts) => void; afterLink?: (p: Parts) => void; omit?: SignedKind[] } = {}) {
  const p: Parts = {
    action: { ...base, ...ids, kind: 'code.merge', profile_version: 1, action_revision: 1, actor_id: 'agent-a', audience: 'synthetic-code-host',
      repository_id: 'repo-a', repository_revision: 1, target_branch: 'main', branch_revision: 1, head_commit: HEAD, expected_base: BASE,
      merge_mode: 'squash', required_checks: ['ci', 'review'], required_approvals: 1 },
    mandate: { ...base, tenant_id: ids.tenant_id, mandate_id: 'mandate-merge-001', revision: 1, control_epoch: 1, issuer_id: 'owner-a', audience: 'synthetic-code-host',
      actor_ids: ['agent-a'], operation: 'code.merge', supplier_ids: ['repo-a'], delivery_ids: ['main'], currency: 'INR', limit_minor: 1,
      issued_at: '2026-12-01T10:00:00Z', expires_at: '2026-12-01T11:00:00Z' },
    permit: { ...base, ...ids, permit_id: 'permit-merge-001', operation_id: 'op-merge-001', reservation_id: 'res-merge-001', mandate_id: 'mandate-merge-001',
      mandate_revision: 1, control_epoch: 1, actor_id: 'agent-a', audience: 'synthetic-code-host', action_revision: 1, currency: 'INR', amount_minor: 0,
      issued_at: '2026-12-01T10:01:00Z', expires_at: '2026-12-01T10:06:00Z' },
    execution: { ...base, ...ids, schema_version: '2', execution_id: 'exec-merge-001', operation_id: 'op-merge-001', obligation_id: 'obligation-merge-001',
      target_order_id: MERGED, currency: 'INR', amount_minor: 0, status: 'COMMITTED', admitted_at: '2026-12-01T10:02:00Z', committed_at: '2026-12-01T10:02:30Z',
      company_ref: 'repo-a' },
    observation: { ...base, ...ids, schema_version: '2', observation_id: 'obs-merge-001', observer_id: 'observer-a', operation_id: 'op-merge-001',
      target_order_id: MERGED, status: 'MATCH', observed_at: '2026-12-01T10:03:00Z', expected_company_ref: 'repo-a', observed_company_ref: 'repo-a',
      observed_state: 'MERGED' },
    control: { ...base, ...ids, control_id: 'control-merge-001', operation_id: 'op-merge-001', action_revision: 1, action_kind: 'code.merge', route_id: 'merge',
      policy: { policy_version: 'merge-policy-1', decision_id: 'decision-merge-001', outcome: 'ALLOW', reasons: ['reviewed-head'], obligations: [],
        context_digest: 'c'.repeat(64), approval_id: 'approval-merge-001' },
      pools: [], outcome: { status: 'COMMITTED', target_order_id: MERGED, amount_minor: 0, currency: 'INR', committed_at: '2026-12-01T10:02:30Z' },
      recorded_at: '2026-12-01T10:02:31Z' },
  };
  opts.alter?.(p);
  // Link the chain the way the engine does: each record names the digest of the one before it.
  const actionDigest = digest('action.code-merge', canonicalBytes(p.action));
  p.permit.action_digest = p.execution.action_digest = p.control.action_digest = actionDigest;
  p.observation.expected_action_digest = actionDigest;
  if (p.observation.observed_action_digest === undefined) p.observation.observed_action_digest = actionDigest;
  p.permit.mandate_digest = digest('mandate', canonicalBytes(p.mandate));
  const permitDigest = digest('permit', canonicalBytes(p.permit));
  p.execution.permit_digest = p.control.permit_digest = permitDigest;
  p.observation.expected_permit_digest = permitDigest;
  if (p.observation.observed_permit_digest === undefined) p.observation.observed_permit_digest = permitDigest;
  const executionDigest = digest('execution', canonicalBytes(p.execution));
  p.observation.execution_digest = p.control.execution_digest = executionDigest;
  opts.afterLink?.(p);
  const records: Record<string, string> = {};
  for (const kind of SIGNED) {
    if (!opts.omit?.includes(kind)) records[`${kind}_jws`] = await sign(kind, bytes(p[kind]), kid, pair.privateKey);
  }
  return { operation_id: 'op-merge-001', action: p.action, records };
}

function audit(bundle: unknown, command = 'audit', extra: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), 'smv-merge-'));
  writeFileSync(join(dir, 't.json'), JSON.stringify(trustStore));
  writeFileSync(join(dir, 'b.json'), JSON.stringify(bundle));
  return spawnSync(process.execPath, [fileURLToPath(new URL('../src/cli.ts', import.meta.url)), command, '--trust', join(dir, 't.json'), '--bundle', join(dir, 'b.json'),
    '--format', 'json', ...extra], { encoding: 'utf8' });
}

test('code.merge: the schema ships with the verifier and is on the public export list', () => {
  assert.ok(kindAvailable('action.code-merge'));
  assert.ok(ACTION_KINDS.includes('action.code-merge'));
  const list = readFileSync(new URL('../../../ci/public-export-files.txt', import.meta.url), 'utf8').split(/\r?\n/);
  assert.ok(list.includes('packages/verifier/schemas/action.code-merge.schema.json'));
});

test('code.merge PASS: a complete receipt verifies in every dimension', async () => {
  const b = await receipt();
  assert.equal(actionKindOf(b.action), 'action.code-merge');
  const r = await verifyBundle(b as any, trust);
  for (const kind of SIGNED) assert.deepEqual([r.records[kind].integrity, r.records[kind].issuer, r.records[kind].payload], ['VALID', 'TRUSTED', 'VALID'], kind);
  assert.equal(r.action.payload, 'VALID');
  assert.equal(r.linkage.status, 'COMPLETE', JSON.stringify(r.linkage.checks.filter((c) => c.status !== 'OK')));
  assert.equal(r.chronology.status, 'CONSISTENT');
  assert.equal(r.observation.status, 'MATCH');
  assert.equal(r.observation.observed_matches_action, true);
  assert.equal(r.controls.status, 'BOUND');
  assert.equal(r.controls.policy?.approval_id, 'approval-merge-001');
});

test('code.merge PASS: audit exits 0 for the complete receipt', async () => {
  const r = audit(await receipt());
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(JSON.parse(r.stdout).controls.status, 'BOUND');
});

test('code.merge FAIL: a changed head commit breaks the receipt', async () => {
  const b = await receipt();
  b.action.head_commit = '4444444444444444444444444444444444444444';
  const report = await verifyBundle(b as any, trust);
  assert.equal(report.linkage.status, 'BROKEN');
  for (const name of ['action_digest:permit', 'action_digest:execution', 'action_digest:observation', 'control:action_digest']) {
    assert.equal(report.linkage.checks.find((c) => c.name === name)?.status, 'MISMATCH', name);
  }
  assert.equal(report.controls.status, 'BROKEN');
  assert.equal(audit(b).status, 1);
});

test('code.merge FAIL: a changed target branch or repository breaks the receipt', async () => {
  for (const [field, value] of [['target_branch', 'release'], ['repository_id', 'repo-b'], ['expected_base', '5555555555555555555555555555555555555555'], ['merge_mode', 'merge']] as const) {
    const b = await receipt();
    b.action[field] = value;
    assert.equal((await verifyBundle(b as any, trust)).linkage.status, 'BROKEN', field);
    assert.equal(audit(b).status, 1, field);
  }
});

test('code.merge FAIL: a merge outside the mandate\'s repository or branch is out of scope', async () => {
  for (const alter of [(p: Parts) => { p.mandate.supplier_ids = ['repo-other']; }, (p: Parts) => { p.mandate.delivery_ids = ['release']; },
    (p: Parts) => { p.mandate.operation = 'service.restart'; }]) {
    const b = await receipt({ alter });
    const r = await verifyBundle(b as any, trust);
    assert.equal(r.linkage.checks.find((c) => c.name === 'within_mandate_scope')?.status, 'MISMATCH');
    assert.equal(audit(b).status, 1);
  }
});

test('code.merge FAIL: audit refuses a receipt with no control record, which verify alone would pass', async () => {
  const b = await receipt({ omit: ['control'] });
  const r = await verifyBundle(b as any, trust);
  assert.equal(r.linkage.status, 'COMPLETE');
  assert.equal(r.observation.status, 'MATCH');
  assert.equal(r.controls.status, 'ABSENT');
  assert.equal(audit(b, 'verify', ['--fail-on', 'integrity,issuer,profile,linkage,chronology,observation']).status, 0);
  const a = audit(b);
  assert.equal(a.status, 1);
  assert.match(a.stderr, /controls/);
});

test('code.merge FAIL: a control record bound to another permit or outcome is refused', async () => {
  for (const afterLink of [(p: Parts) => { p.control.permit_digest = 'd'.repeat(64); }, (p: Parts) => { p.control.outcome.target_order_id = HEAD; },
    (p: Parts) => { p.control.recorded_at = '2026-12-01T10:02:00Z'; }]) {
    const b = await receipt({ afterLink });
    assert.equal((await verifyBundle(b as any, trust)).controls.status, 'BROKEN');
    assert.equal(audit(b).status, 1);
  }
});

test('code.merge FAIL: a control record signed by a key not trusted for controls is refused', async () => {
  const b = await receipt();
  const limited = { ...trustStore, keys: [{ ...trustStore.keys[0], purposes: trustStore.keys[0].purposes.filter((x) => x !== 'SM-CONTROL+JWS') }] };
  const r = await verifyBundle(b as any, await loadTrustStore(limited as any));
  assert.equal(r.records.control.issuer, 'UNTRUSTED');
  assert.equal(r.controls.status, 'UNVERIFIED');
});

test('code.merge FAIL: the destination did not show the approved merge', async () => {
  const mismatch = await receipt({ alter: (p) => { p.observation.status = 'MISMATCH'; p.observation.observed_action_digest = 'e'.repeat(64); } });
  assert.equal((await verifyBundle(mismatch as any, trust)).observation.status, 'MISMATCH');
  assert.equal(audit(mismatch).status, 1);
  const unknown = await receipt({ alter: (p) => { p.observation.status = 'INSUFFICIENT_EVIDENCE'; p.observation.observed_action_digest = null; } });
  assert.equal((await verifyBundle(unknown as any, trust)).observation.status, 'INSUFFICIENT_EVIDENCE');
  assert.equal(audit(unknown).status, 1);
  const pending = await receipt({ omit: ['observation'] });
  assert.equal((await verifyBundle(pending as any, trust)).observation.status, 'NOT_OBSERVED');
  assert.equal(audit(pending).status, 1);
});

test('code.merge FAIL: a tampered signature or an untrusted signer is refused', async () => {
  const b = await receipt();
  const [h, payload, sig] = b.records.execution_jws.split('.');
  const changed = JSON.parse(Buffer.from(payload, 'base64url').toString());
  changed.target_order_id = HEAD;
  const tampered = { ...b, records: { ...b.records, execution_jws: [h, Buffer.from(JSON.stringify(changed)).toString('base64url'), sig].join('.') } };
  assert.equal((await verifyBundle(tampered as any, trust)).records.execution.integrity, 'INVALID');
  assert.equal(audit(tampered).status, 1);
  const other = await generateKeyPair('ES256', { extractable: true });
  const otherJwk = await exportJWK(other.publicKey);
  const stranger = await loadTrustStore({ trust_store_version: '1', keys: [{ ...trustStore.keys[0], kid: await calculateJwkThumbprint(otherJwk, 'sha256'),
    jwk: { kty: 'EC', crv: 'P-256', x: otherJwk.x, y: otherJwk.y } }] } as any);
  const r = await verifyBundle(b as any, stranger);
  for (const kind of SIGNED) assert.equal(r.records[kind].issuer, 'UNTRUSTED', kind);
});

test('code.merge FAIL: the action payload itself must be a real, closed merge description', async () => {
  const good = (await receipt()).action;
  assert.doesNotThrow(() => validate('action.code-merge', bytes(good)));
  const bad: [string, (a: any) => void][] = [
    ['head equals the expected base', (a) => { a.head_commit = a.expected_base; }],
    ['abbreviated commit', (a) => { a.head_commit = '1111111'; }],
    ['unsorted required checks', (a) => { a.required_checks = ['review', 'ci']; }],
    ['unknown merge mode', (a) => { a.merge_mode = 'fast-forward'; }],
    ['unknown field', (a) => { a.force = true; }],
    ['missing target branch', (a) => { delete a.target_branch; }],
  ];
  for (const [name, change] of bad) {
    const a = JSON.parse(JSON.stringify(good));
    change(a);
    assert.throws(() => validate('action.code-merge', bytes(a)), name);
    const b = await receipt();
    b.action = a;
    assert.equal(audit(b).status, 1, name);
  }
});

test('code.merge: a purchase permit never authorises a merge (separate digest domains)', async () => {
  const a = (await receipt()).action;
  assert.notEqual(digest('action.code-merge', canonicalBytes(a)), digest('action', canonicalBytes(a)));
});
