// A TypeScript program that the npm consumer test type checks against the
// installed rustleaks package. The project is CommonJS, so this file is
// compiled as a CommonJS module.

import { createEngine, isRustleaksError } from "rustleaks";
import type { Engine, Finding, ScanResult } from "rustleaks";

export async function count(text: string): Promise<number> {
  const engine: Engine = await createEngine();
  try {
    const result: ScanResult = await engine.scanText(text);
    const findings: readonly Finding[] = result.findings;
    return findings.filter((finding) => finding.ruleId.length > 0 && finding.startLine >= 0).length;
  } catch (error: unknown) {
    if (isRustleaksError(error)) {
      const code: string = error.code;
      throw new Error(code);
    }
    throw error;
  } finally {
    await engine.close();
  }
}
