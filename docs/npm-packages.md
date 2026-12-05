# npm packages

Three packages are prepared for npm. None is published: each keeps
`"private": true`, which makes `npm publish` refuse it, and no script in this
repository runs a publish command.

| Package | Directory | Entry points | Runtime dependencies |
|---|---|---|---|
| `@irontrex/steelmatter-sdk` | `packages/sdk` | library | none |
| `@irontrex/steelmatter-verifier` | `packages/verifier` | library, `steelmatter-verify` | `ajv`, `ajv-formats`, `canonicalize`, `jose` (exact versions) |
| `@irontrex/steelmatter-mcp` | `adapters/mcp` | library, `steelmatter-mcp` | `@irontrex/steelmatter-sdk` |

All three are ES modules for Node 26.11.0 or later, ship JavaScript with
declaration files from `dist/`, and carry `README.md`, `LICENSE` and `NOTICE`.
`LICENSE` and `NOTICE` in each package directory are copies of the files at
the repository root; the pack check fails if they differ. The adapter's
declarations use Node's types, so a TypeScript consumer of it needs
`@types/node`.

## Pack and check

```bash
scripts/pack-npm
```

This builds the packages, writes the tarballs and `SHA256SUMS` to `dist/npm`
and checks them (`tools/packnpm/pack.mjs`):

- each manifest: name, version, licence, repository directory, `exports`,
  `main`, `types` and `bin` targets present, no lifecycle scripts;
- each tarball: only `dist`, the README, the licence files and, for the
  verifier, `schemas`; no TypeScript source, tests, lockfiles or
  configuration; every `.js` has its `.d.ts`; every dependency is an exact
  registry version;
- the tarballs installed together into an empty project: imports by name, a
  TypeScript consumer compiled against the shipped declarations, and
  `steelmatter-verify` and `steelmatter-mcp` started from `node_modules/.bin`.

Inside this repository the adapter depends on the SDK through
`file:../../packages/sdk`, which a registry cannot resolve. `scripts/pack-npm`
therefore packs the adapter from a staged copy whose dependency is the SDK's
exact version. Publish the adapter only from that tarball, never with
`npm publish` in `adapters/mcp`.

The CI phases also cover the published form: `scripts/test-sdk` and
`scripts/test-verifier` install each tarball on its own, and `scripts/test-mcp`
installs the adapter with the SDK.

## Before a first publication

These are release decisions and are not made here:

1. Choose the version. All three are `0.0.0`; the adapter's packed dependency
   follows the SDK's version.
2. Remove `"private": true` from the packages being released.
3. Confirm the registry scope `@irontrex` and its access. `publishConfig.access`
   is `public`.
4. Run `scripts/pack-npm` on the release commit with the pinned Node, then
   publish the tarballs from `dist/npm`, the SDK before the adapter.
