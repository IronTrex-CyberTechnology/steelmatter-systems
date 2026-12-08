// Browser stand-in for node:fs. The verifier reads its JSON Schemas with
// readFileSync(new URL('../schemas/<kind>.schema.json', import.meta.url));
// the same schema files are bundled here at build time, unchanged: the five
// baseline kinds, the Module 1 control record and the service.restart action.
// The action profile schemas (software.deploy and the design profiles) are
// not bundled: the browser verifier does not have those kinds, and the
// verifier treats a profile schema that is not available as an absent kind.
import mandate from '../../../packages/verifier/schemas/mandate.schema.json' with { type: 'json' };
import action from '../../../packages/verifier/schemas/action.schema.json' with { type: 'json' };
import permit from '../../../packages/verifier/schemas/permit.schema.json' with { type: 'json' };
import execution from '../../../packages/verifier/schemas/execution.schema.json' with { type: 'json' };
import observation from '../../../packages/verifier/schemas/observation.schema.json' with { type: 'json' };
import control from '../../../packages/verifier/schemas/control.schema.json' with { type: 'json' };
import restart from '../../../packages/verifier/schemas/action.service-restart.schema.json' with { type: 'json' };

const schemas: Record<string, unknown> = { mandate, action, permit, execution, observation, control, 'action.service-restart': restart };

export function readFileSync(path: string | URL): string {
  const m = /\/schemas\/([a-z.-]+)\.schema\.json$/.exec(String(path));
  if (!m || !(m[1] in schemas)) throw new Error(`file not available in the browser bundle: ${String(path)}`);
  return JSON.stringify(schemas[m[1]]);
}

export function writeFileSync(): never {
  throw new Error('writeFileSync is not available in the browser');
}
