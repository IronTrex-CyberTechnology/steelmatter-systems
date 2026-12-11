#!/usr/bin/env node
// steelmatter-verify: offline verifier for Steelmatter evidence. It makes no
// network calls and needs no engine, database or model API.
//
//   steelmatter-verify verify --trust TRUST_STORE.json --bundle EVIDENCE.json [--now RFC3339] [--format text|json]
//                             [--fail-on integrity,issuer,profile,linkage,chronology,observation,usability,controls]
//     Prints a report with each dimension separate. Exit 0 once a report is
//     produced, unless --fail-on names dimensions that must be clean (then 1).
//     Exit 2 for usage or input errors.
//
//   steelmatter-verify audit  --trust TRUST_STORE.json --bundle EVIDENCE.json [--now RFC3339] [--format text|json] [--fail-on LIST]
//     The same report, with a verdict in the exit status: 0 only for trusted, linked, chronologically consistent
//     evidence with a matching observation. A code.merge receipt must also carry a bound control record.
//
//   steelmatter-verify flight --trust TRUST_STORE.json --bundle EVIDENCE.json [--original ORIGINAL.json] [--format text|json]
//                             [--fail-on integrity,recomputation,reversal]
//     Verifies the bundle's flight record (Module 1 B11): the signed sequence, each material against its signed digest, the links to
//     the other records, and with --original the link from a reversal to the operation it reverses. Two separate results: integrity
//     of what is present, and what was withheld and cannot be recomputed. Available only in builds that ship src/flight.ts.
//
//   steelmatter-verify cross IN OUT   (contract tooling for the Go/TypeScript conformance suite)
import { readFileSync, writeFileSync } from 'node:fs';
import { generateKeyPair, exportJWK, calculateJwkThumbprint } from 'jose';
import { actionKindOf, verify, sign, signingInput, loadTrustStore, parseStrict, parseTimestamp, type SignedKind } from './index.ts';
import { verifyBundle, type EvidenceReport } from './evidence.ts';

function usage(msg?: string): never {
  if (msg) console.error(`steelmatter-verify: ${msg}`);
  console.error('usage: steelmatter-verify (verify|audit) --trust FILE --bundle FILE [--now RFC3339] [--format text|json] [--fail-on LIST]\n  --fail-on dimensions: integrity,issuer,profile,linkage,chronology,observation,usability,controls');
  process.exit(2);
}

function flags(args: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < args.length; i += 2) {
    if (!args[i]?.startsWith('--') || args[i + 1] === undefined) usage(`bad argument ${args[i] ?? ''}`);
    out[args[i].slice(2)] = args[i + 1];
  }
  return out;
}

export function failures(r: EvidenceReport, dims: string[]): string[] {
  // The control record is optional in a bundle: a missing one is reported
  // under `controls`, not as an integrity, issuer or profile failure.
  const recs = Object.entries(r.records).filter(([k, x]) => !(k === 'control' && x.integrity === 'MISSING'));
  const bad: string[] = [];
  // An observed match is actionable only for an authentic, linked bundle.
  const required = new Set(dims);
  if (required.has('observation')) {
    for (const prerequisite of ['integrity', 'issuer', 'profile', 'linkage']) required.add(prerequisite);
  }
  for (const d of required) {
    if (d === 'integrity' && recs.some(([, x]) => x.integrity !== 'VALID')) bad.push(d);
    else if (d === 'issuer' && recs.some(([, x]) => x.issuer !== 'TRUSTED')) bad.push(d);
    else if (d === 'profile' && (recs.some(([, x]) => x.profile !== 'SUPPORTED' || x.payload !== 'VALID') || r.action.payload !== 'VALID')) bad.push(d);
    else if (d === 'linkage' && r.linkage.status !== 'COMPLETE') bad.push(d);
    else if (d === 'chronology' && r.chronology.status !== 'CONSISTENT') bad.push(d);
    else if (d === 'observation' && (r.observation.status !== 'MATCH' || r.observation.observed_matches_action !== true)) bad.push(d);
    else if (d === 'usability' && r.usability.permit !== 'USABLE') bad.push(d);
    else if (d === 'controls' && r.controls.status !== 'BOUND') bad.push(d);
    else if (!['integrity', 'issuer', 'profile', 'linkage', 'chronology', 'observation', 'usability', 'controls'].includes(d)) usage(`unknown --fail-on dimension ${d}`);
  }
  return bad;
}

function text(r: EvidenceReport): string {
  const lines = [`operation ${r.operation_id ?? '(none)'} evaluated at ${r.evaluated_at}`, '', 'records:'];
  for (const [k, x] of Object.entries(r.records)) {
    lines.push(`  ${k.padEnd(12)} integrity=${x.integrity} issuer=${x.issuer} profile=${x.profile} payload=${x.payload}${x.code ? ` (${x.code})` : ''}`);
  }
  lines.push(`  ${'action'.padEnd(12)} payload=${r.action.payload}${r.action.digest ? ` digest=${r.action.digest}` : ''}`);
  lines.push('', `usability: permit=${r.usability.permit} mandate=${r.usability.mandate}`, `  ${r.usability.note}`);
  lines.push('', `linkage: ${r.linkage.status}`);
  for (const c of r.linkage.checks.filter((c) => c.status !== 'OK')) lines.push(`  ${c.status.padEnd(8)} ${c.name}${c.detail ? ` (${c.detail})` : ''}`);
  lines.push('', `chronology: ${r.chronology.status}`);
  for (const c of r.chronology.checks.filter((c) => c.status !== 'OK')) lines.push(`  ${c.status.padEnd(8)} ${c.name}${c.detail ? ` (${c.detail})` : ''}`);
  lines.push('', `observation: ${r.observation.status} observed_matches_action=${r.observation.observed_matches_action}`);
  lines.push('', `controls: ${r.controls.status}`);
  if (r.controls.policy) lines.push(`  policy ${r.controls.policy.policy_version} decision=${r.controls.policy.decision_id} outcome=${r.controls.policy.outcome}` +
    `${r.controls.policy.assessment_id ? ` assessment=${r.controls.policy.assessment_id}` : ''}${r.controls.policy.approval_id ? ` approval=${r.controls.policy.approval_id}` : ''}`);
  if (r.controls.grant_chain) lines.push(`  grant chain ${r.controls.grant_chain.join(' > ')}`);
  for (const p of r.controls.pools ?? []) lines.push(`  pool ${p.pool_id} ${p.kind} ${p.quantity} ${p.state}`);
  for (const c of r.controls.checks.filter((c) => c.status !== 'OK')) lines.push(`  ${c.status.padEnd(8)} ${c.name}${c.detail ? ` (${c.detail})` : ''}`);
  lines.push('', 'No overall verdict is given; each line above is a separate result.');
  return lines.join('\n');
}

async function verifyCmd(args: string[], audit = false): Promise<void> {
  const f = flags(args);
  if (!f.trust || !f.bundle) usage('--trust and --bundle are required (trust anchors are never fetched)');
  let trust, bundle;
  try {
    trust = await loadTrustStore(new Uint8Array(readFileSync(f.trust)));
    bundle = parseStrict(new Uint8Array(readFileSync(f.bundle)));
  } catch (e) {
    usage(`cannot load input: ${(e as Error).message}`);
  }
  let now: number | undefined;
  if (f.now !== undefined) {
    const t = parseTimestamp(f.now);
    if (t === null) usage('--now must be YYYY-MM-DDTHH:MM:SSZ');
    now = t;
  }
  const report = await verifyBundle(bundle, trust, now);
  process.stdout.write((f.format === 'json' ? JSON.stringify(report, null, 2) : text(report)) + '\n');
  const dimensions = f['fail-on'] ? f['fail-on'].split(',') : [];
  if (audit) {
    dimensions.push('observation', 'chronology');
    // A code.merge receipt is audited with its control record: the signed
    // policy decision, grant lineage and outcome must be present and bound
    // to this exact merge. A purchase or restart receipt audits as before.
    const action = typeof bundle === 'object' && bundle !== null && !Array.isArray(bundle) ? bundle.action : undefined;
    if (actionKindOf(action) === 'action.code-merge') dimensions.push('controls');
  }
  const bad = failures(report, dimensions);
  if (bad.length > 0) {
    console.error(`steelmatter-verify: --fail-on dimensions not clean: ${bad.join(', ')}`);
    process.exit(1);
  }
}

async function cross(inPath: string, outPath: string): Promise<void> {
  const input = JSON.parse(readFileSync(inPath, 'utf8'));
  const trust = await loadTrustStore(input.trust_store);
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const jwk = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(jwk, 'sha256');
  const out: any = {
    trust_store: {
      trust_store_version: '1',
      keys: [{ kid, name: 'ts-fresh-signer', alg: 'ES256', synthetic: true, created_at: new Date().toISOString().slice(0, 19) + 'Z',
        purposes: ['SM-MANDATE+JWS', 'SM-PERMIT+JWS', 'SM-EXECUTION+JWS', 'SM-OBSERVATION+JWS'],
        jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } }],
    },
    verified_go: [],
    signed: [],
  };
  for (const item of input.signed) {
    const v = await verify(item.jws, item.kind as SignedKind, trust);
    out.verified_go.push({ kind: item.kind, digest: v.digest });
    const jws = await sign(item.kind, v.payload, kid, privateKey);
    out.signed.push({ kind: item.kind, jws, signing_input: signingInput(item.kind, kid, v.payload) });
  }
  writeFileSync(outPath, JSON.stringify(out, null, 2) + '\n');
}

// The flight module is not part of every build: it is loaded by a computed name so a build without it still compiles and runs.
async function flightCmd(args: string[]): Promise<void> {
  const f = flags(args);
  if (!f.trust || !f.bundle) usage('--trust and --bundle are required (trust anchors are never fetched)');
  const name = './flight' + (import.meta.url.endsWith('.ts') ? '.ts' : '.js');
  const mod: any = await import(name).catch(() => null);
  if (!mod) usage('this build of the verifier does not include flight record verification');
  let trust, bundle, original;
  try {
    trust = await loadTrustStore(new Uint8Array(readFileSync(f.trust)));
    bundle = parseStrict(new Uint8Array(readFileSync(f.bundle)));
    if (f.original !== undefined) original = parseStrict(new Uint8Array(readFileSync(f.original)));
  } catch (e) {
    usage(`cannot load input: ${(e as Error).message}`);
  }
  const report = await mod.verifyFlight(bundle, trust, { original });
  if (f.format === 'json') process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  else {
    const lines = [`operation ${report.operation_id ?? '(none)'}`, `flight record: ${report.record.integrity}${report.record.code ? ` (${report.record.code})` : ''}`,
      `state: ${report.state ?? '-'}  kind: ${report.action_kind ?? '-'}  entries: ${report.entries}`, '', `integrity of what is present: ${report.integrity}`];
    for (const c of [...report.links, ...report.sequence].filter((c: any) => c.status !== 'OK')) lines.push(`  ${c.status.padEnd(8)} ${c.name}${c.detail ? ` (${c.detail})` : ''}`);
    lines.push(`recomputation: ${report.recomputation}`);
    for (const n of report.not_recomputable) lines.push(`  cannot be recomputed: ${n}`);
    for (const n of report.digest_only) lines.push(`  bound by digest only: ${n}`);
    if (report.reversal) lines.push('', `reversal of ${report.reversal.reverses_operation_id}: ${report.reversal.status}`);
    lines.push('', report.note);
    process.stdout.write(lines.join('\n') + '\n');
  }
  const bad: string[] = [];
  for (const d of f['fail-on'] ? f['fail-on'].split(',') : []) {
    if (d === 'integrity' && report.integrity !== 'INTACT') bad.push(d);
    else if (d === 'recomputation' && report.recomputation !== 'AVAILABLE') bad.push(d);
    else if (d === 'reversal' && report.reversal?.status !== 'LINKED') bad.push(d);
    else if (!['integrity', 'recomputation', 'reversal'].includes(d)) usage(`unknown --fail-on dimension ${d}`);
  }
  if (bad.length > 0) {
    console.error(`steelmatter-verify: --fail-on dimensions not clean: ${bad.join(', ')}`);
    process.exit(1);
  }
}

const [cmd, ...args] = process.argv.slice(2);
const run = cmd === 'verify' || cmd === 'audit' ? verifyCmd(args, cmd === 'audit') : cmd === 'flight' ? flightCmd(args) : cmd === 'cross' && args.length === 2 ? cross(args[0], args[1]) : usage();
run.catch((e) => {
  console.error(`steelmatter-verify: ${e?.code ?? ''} ${e?.message ?? e}`);
  process.exit(2);
});
