// An ES module that the npm consumer test type checks against the installed
// rustleaks package, which is CommonJS.

import { createEngine } from "rustleaks";

const engine = await createEngine();
const rules: number = engine.rules.length;
await engine.close();
console.log(rules);
