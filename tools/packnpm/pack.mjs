#!/usr/bin/env node
// Pack the npm packages and check the tarballs as a registry user would get
// them. It never publishes and never contacts a registry to upload anything.
//
//   node tools/packnpm/pack.mjs --out DIR [--only sdk,verifier,mcp]
//
// The packages must be built first (scripts/pack-npm does that). For each
// package it checks the manifest, packs it with `npm pack`, checks the
// tarball's file list and packed manifest, and writes SHA256SUMS. It then
// installs the tarballs together into an empty project and uses only the
// installed packages: imports by name, a TypeScript consumer compiled against
// the shipped declarations, and both command-line entry points.
//
// The MCP adapter depends on the SDK through a file: link inside this
// repository. A registry cannot resolve that, so the adapter is packed from a
// staged copy whose dependency is the SDK's exact version.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PACKAGES = {
  sdk: { dir: 'packages/sdk', name: '@irontrex/steelmatter-sdk', top: ['LICENSE', 'NOTICE', 'README.md', 'dist', 'package.json'] },
  verifier: { dir: 'packages/verifier', name: '@irontrex/steelmatter-verifier', top: ['LICENSE', 'NOTICE', 'README.md', 'dist', 'package.json', 'schemas'] },
  mcp: { dir: 'adapters/mcp', name: '@irontrex/steelmatter-mcp', top: ['LICENSE', 'NOTICE', 'README.md', 'dist', 'package.json'] },
};

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const outArg = opt('--out');
if (!outArg) fail('usage: node tools/packnpm/pack.mjs --out DIR [--only sdk,verifier,mcp]');
const only = (opt('--only') ?? 'sdk,verifier,mcp').split(',');
for (const k of only) if (!PACKAGES[k]) fail(`unknown package ${k}`);
if (only.includes('mcp') && !only.includes('sdk')) fail('mcp needs sdk: the adapter is installed together with the SDK tarball');
const out = resolve(outArg);
mkdirSync(out, { recursive: true });

function fail(msg) { console.error(`pack-npm: ${msg}`); process.exit(1); }
function check(ok, msg) { if (!ok) fail(msg); }
function run(cmd, argv, o = {}) {
  const r = spawnSync(cmd, argv, { encoding: 'utf8', timeout: 180_000, ...o });
  return { status: r.status, stdout: String(r.stdout ?? ''), stderr: String(r.stderr ?? '') };
}
function must(cmd, argv, o = {}) {
  const r = run(cmd, argv, o);
  check(r.status === 0, `${cmd} ${argv.join(' ')} failed (${r.status}):\n${r.stdout}${r.stderr}`);
  return r.stdout;
}
const json = (p) => JSON.parse(readFileSync(p, 'utf8'));
const sha256 = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');

// Every target a manifest names: main, types, exports and bin.
function targets(m) {
  const t = [m.main, m.types];
  const walk = (v) => { if (typeof v === 'string') t.push(v); else if (v && typeof v === 'object') Object.values(v).forEach(walk); };
  walk(m.exports);
  walk(m.bin);
  return [...new Set(t.filter(Boolean))].map((p) => p.replace(/^\.\//, ''));
}

function checkManifest(key, dir, m) {
  const p = PACKAGES[key];
  check(m.name === p.name, `${p.dir}: name is ${m.name}`);
  check(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(m.version ?? ''), `${p.dir}: version ${m.version} is not a semantic version`);
  check(m.license === 'Apache-2.0', `${p.dir}: license is ${m.license}`);
  check(m.type === 'module' && m.engines?.node, `${p.dir}: type and engines.node are required`);
  check(m.description && m.homepage && m.bugs?.url, `${p.dir}: description, homepage and bugs are required`);
  check(m.repository?.url?.endsWith('/steelmatter-systems.git') && m.repository.directory === p.dir, `${p.dir}: repository must name this repository and directory`);
  check(m.exports?.['.']?.types && m.exports['.'].default, `${p.dir}: exports["."] needs types and default`);
  check(!m.scripts || !Object.keys(m.scripts).some((s) => /^(pre|post)?(install|publish|pack)$|^prepare$|^prepublishOnly$/.test(s)), `${p.dir}: lifecycle scripts are not allowed`);
  for (const t of targets(m)) check(existsSync(join(dir, t)), `${p.dir}: ${t} is named in package.json and does not exist (build first)`);
  for (const b of Object.values(m.bin ?? {})) check(readFileSync(join(dir, b), 'utf8').startsWith('#!/usr/bin/env node\n'), `${p.dir}: ${b} has no node shebang`);
  for (const f of ['LICENSE', 'NOTICE']) {
    check(existsSync(join(dir, f)) && sha256(join(dir, f)) === sha256(join(root, f)), `${p.dir}/${f} must be a copy of the repository's ${f}`);
  }
  check(existsSync(join(dir, 'README.md')), `${p.dir}: README.md is missing`);
}

const packed = {};
const tmp = mkdtempSync(join(tmpdir(), 'sm-pack-'));
for (const key of only) {
  const p = PACKAGES[key];
  let dir = join(root, p.dir);
  const m = json(join(dir, 'package.json'));
  checkManifest(key, dir, m);
  if (key === 'mcp') {
    const sdk = json(join(root, PACKAGES.sdk.dir, 'package.json'));
    check(m.dependencies?.[sdk.name] === 'file:../../packages/sdk', `${p.dir}: expected the in-repository SDK link`);
    const stage = join(tmp, 'mcp-stage');
    cpSync(dir, stage, { recursive: true, filter: (src) => !/(^|[\\/])node_modules$/.test(src) });
    m.dependencies[sdk.name] = sdk.version;
    writeFileSync(join(stage, 'package.json'), JSON.stringify(m, null, 2) + '\n');
    dir = stage;
  }
  const info = JSON.parse(must('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', out], { cwd: dir }))[0];
  const tarball = join(out, info.filename);
  const files = info.files.map((f) => f.path).sort();

  // The tarball: built output, declarations, documentation and licence only.
  const top = [...new Set(files.map((f) => f.split('/')[0]))].sort();
  check(JSON.stringify(top) === JSON.stringify(p.top), `${info.filename}: top-level entries ${top} (want ${p.top})`);
  for (const f of files) {
    check(!/(^|\/)(src|test|node_modules)\//.test(f) && !/(^|\/)\.npmrc$|tsconfig|package-lock\.json|\.env|\.pem$/.test(f), `${info.filename}: ${f} must not be published`);
    check(!f.endsWith('.ts') || f.endsWith('.d.ts'), `${info.filename}: TypeScript source ${f} must not be published`);
  }
  for (const t of targets(m)) check(files.includes(t), `${info.filename}: ${t} is named in package.json and is not in the tarball`);
  for (const f of files.filter((f) => f.startsWith('dist/') && f.endsWith('.js'))) {
    check(files.includes(f.replace(/\.js$/, '.d.ts')), `${info.filename}: ${f} ships without its declaration file`);
  }
  // The manifest as packed.
  const pm = JSON.parse(must('tar', ['-xzOf', tarball, 'package/package.json']));
  for (const [dep, spec] of Object.entries({ ...pm.dependencies, ...pm.peerDependencies, ...pm.optionalDependencies })) {
    check(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(spec), `${info.filename}: dependency ${dep}@${spec} is not an exact registry version`);
  }
  packed[key] = { tarball, filename: info.filename, name: pm.name, version: pm.version, files: files.length, size: info.size, unpacked: info.unpackedSize, private: pm.private === true, bin: Object.keys(pm.bin ?? {}) };
}
writeFileSync(join(out, 'SHA256SUMS'), Object.values(packed).map((p) => `${sha256(p.tarball)}  ${p.filename}\n`).join(''));

// Install the tarballs together into an empty project.
const app = join(tmp, 'app');
mkdirSync(app);
writeFileSync(join(app, 'package.json'), JSON.stringify({ name: 'sm-install-check', private: true, type: 'module' }));
must('npm', ['install', '--prefer-offline', '--no-audit', '--no-fund', '--ignore-scripts', ...Object.values(packed).map((p) => p.tarball)], { cwd: app });
for (const p of Object.values(packed)) {
  const at = join(app, 'node_modules', ...p.name.split('/'));
  check(realpathSync(at) === realpathSync(app) + at.slice(app.length), `${p.name} was linked, not installed from its tarball`);
  check(json(join(at, 'package.json')).version === p.version, `${p.name}: installed version differs from the tarball`);
}

const imports = {
  sdk: `import { SteelmatterClient, SteelmatterApiError, formatINR } from '@irontrex/steelmatter-sdk';
if (typeof SteelmatterClient !== 'function' || typeof SteelmatterApiError !== 'function' || formatINR(100000000) === '') throw new Error('sdk exports');`,
  verifier: `import { verifyBundle, loadTrustStore, ContractError, REPORT_VERSION } from '@irontrex/steelmatter-verifier';
if (typeof verifyBundle !== 'function' || typeof loadTrustStore !== 'function' || typeof ContractError !== 'function' || !REPORT_VERSION) throw new Error('verifier exports');`,
  mcp: `import { McpServer, toolDefinitions, loadConfig } from '@irontrex/steelmatter-mcp';
if (typeof McpServer !== 'function' || typeof loadConfig !== 'function' || toolDefinitions().length === 0) throw new Error('mcp exports');`,
};
// A TypeScript consumer of each package. The SDK and the verifier need no
// ambient types; the adapter's declarations use Node's (loadConfig takes a
// NodeJS.ProcessEnv), so its consumer has @types/node, as a Node project does.
const consumers = {
  sdk: { types: '', source: `import { SteelmatterClient, type MandateCreateRequest } from '@irontrex/steelmatter-sdk';
export const client: SteelmatterClient = new SteelmatterClient({ baseUrl: 'http://127.0.0.1:1', token: 't' });
export const request: MandateCreateRequest = { actor_ids: ['a'], audience: 'x', supplier_ids: ['s'], delivery_ids: ['d'], currency: 'INR', limit_minor: 1, expires_at: '2026-10-16T00:00:00Z' };` },
  verifier: { types: '', source: `import { verifyBundle, type EvidenceReport, type TrustStore } from '@irontrex/steelmatter-verifier';
export async function check(bundle: Parameters<typeof verifyBundle>[0], trust: TrustStore): Promise<EvidenceReport> { return verifyBundle(bundle, trust); }` },
  mcp: { types: 'node', source: `import { McpServer, toolDefinitions, loadConfig, type AdapterConfig, type ToolDefinition } from '@irontrex/steelmatter-mcp';
export const tools: ToolDefinition[] = toolDefinitions();
export const config: AdapterConfig = loadConfig(process.env);
export const server: typeof McpServer = McpServer;` },
};
writeFileSync(join(app, 'imports.mjs'), only.map((k) => imports[k]).join('\n') + "\nprocess.stdout.write('imports ok');\n");
check(must(process.execPath, ['imports.mjs'], { cwd: app }) === 'imports ok', 'importing the installed packages by name failed');
const sdkModules = join(root, PACKAGES.sdk.dir, 'node_modules');
const tsc = join(sdkModules, '.bin', 'tsc');
check(existsSync(tsc), 'packages/sdk/node_modules is missing: install the SDK dependencies first');
for (const k of only) {
  writeFileSync(join(app, `consumer-${k}.ts`), consumers[k].source + '\n');
  must(tsc, ['--noEmit', '--strict', '--module', 'nodenext', '--moduleResolution', 'nodenext', '--target', 'es2023', '--skipLibCheck',
    '--typeRoots', join(sdkModules, '@types'), '--types', consumers[k].types, `consumer-${k}.ts`], { cwd: app });
}

const bin = (n) => join(app, 'node_modules', '.bin', n);
if (packed.verifier) {
  const r = run(bin('steelmatter-verify'), [], { cwd: app });
  check(r.status === 2 && r.stderr.includes('usage: steelmatter-verify (verify|audit) --trust'), `steelmatter-verify without arguments: status ${r.status}\n${r.stderr}`);
}
if (packed.mcp) {
  const r = run(bin('steelmatter-mcp'), [], { cwd: app, input: '', env: { PATH: process.env.PATH ?? '', STEELMATTER_MCP_TOKEN: 'synthetic-token' } });
  check(r.status === 0 && /ready; service http:\/\/127\.0\.0\.1:8080/.test(r.stderr) && r.stdout === '', `steelmatter-mcp on empty input: status ${r.status}\n${r.stdout}${r.stderr}`);
}
rmSync(tmp, { recursive: true, force: true });

for (const p of Object.values(packed)) {
  console.log(`${p.filename}: ${p.name}@${p.version}, ${p.files} files, ${p.size} bytes packed, ${p.unpacked} unpacked${p.bin.length ? `, bin ${p.bin.join(', ')}` : ''}${p.private ? ', "private": true (npm refuses to publish it)' : ''}`);
}
console.log(`installed together into an empty project: imports by name, typed consumer${packed.verifier || packed.mcp ? ', command-line entry points' : ''}: ok`);
console.log(`tarballs and SHA256SUMS in ${out}`);
