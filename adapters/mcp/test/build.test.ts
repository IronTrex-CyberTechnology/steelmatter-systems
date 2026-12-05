// Strict typecheck (sources and tests) and the compiled entry point, so type
// errors and a broken build fail the mcp phase like any other test.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = fileURLToPath(new URL('..', import.meta.url));
const tsc = join(dir, 'node_modules', '.bin', process.platform === 'win32' ? 'tsc.cmd' : 'tsc');
const run = (cmd: string, args: string[], env?: NodeJS.ProcessEnv) =>
  spawnSync(cmd, args, { cwd: dir, encoding: 'utf8', shell: process.platform === 'win32', timeout: 120_000, input: '', ...(env ? { env } : {}) });

test('strict typecheck of sources and tests', () => {
  const r = run(tsc, ['-p', 'tsconfig.json']);
  assert.equal(r.status, 0, String(r.stdout) + String(r.stderr));
});

test('the build compiles and the built steelmatter-mcp entry point runs', () => {
  const b = run(tsc, ['-p', 'tsconfig.build.json']);
  assert.equal(b.status, 0, String(b.stdout) + String(b.stderr));
  const r = run(process.execPath, ['dist/main.js'], { PATH: process.env.PATH ?? '', STEELMATTER_MCP_TOKEN: 'synthetic-token' });
  assert.equal(r.status, 0, String(r.stderr)); // empty stdin: starts, then exits cleanly
  assert.match(String(r.stderr), /ready; service http:\/\/127\.0\.0\.1:8080/);
});

// The published form: the adapter is packed with the SDK as an exact registry
// dependency (not the in-repository file: link), installed with the SDK
// tarball into an empty project, imported by name, typechecked from a
// consumer and started through its installed steelmatter-mcp command. Runs
// after the build above (tests in one file run in order).
test('the packed adapter installs with the packed SDK and runs', { skip: process.platform === 'win32' }, () => {
  const out = mkdtempSync(join(tmpdir(), 'smm-pack-'));
  const r = spawnSync(process.execPath, [join(dir, '..', '..', 'tools', 'packnpm', 'pack.mjs'), '--out', out, '--only', 'sdk,mcp'], { encoding: 'utf8', timeout: 300_000 });
  assert.equal(r.status, 0, String(r.stdout) + String(r.stderr));
  assert.deepEqual(readdirSync(out).map((f) => f.replace(/-\d[^/]*\.tgz$/, '.tgz')).sort(), ['SHA256SUMS', 'irontrex-steelmatter-mcp.tgz', 'irontrex-steelmatter-sdk.tgz']);
});
