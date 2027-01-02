// Type checks a consumer of the package's declarations with TypeScript
// 5.7, 6.0 and 7.0. It is compiled, never run.

import {
  type Base64Mode,
  type Budget,
  BudgetExceededError,
  type BudgetName,
  ConfigError,
  type ConfigErrorKind,
  createEngine,
  type Engine,
  type EngineOptions,
  type Finding,
  type FindingJSON,
  isRustleaksError,
  LibraryError,
  type LibraryErrorKind,
  redactText,
  type RequiredFinding,
  type RequiredFindingJSON,
  type Rule,
  RustleaksError,
  type RustleaksErrorCode,
  type ScanOptions,
  type ScanResult,
  type Termination,
  type Usage,
  version,
} from "rustleaks";

async function main(): Promise<void> {
  const budget: Budget = { findingRecords: 1_000, workUnits: Infinity };
  const mode: Base64Mode = "extended";
  const options: EngineOptions = {
    allowComments: false,
    budget,
    base64Mode: mode,
    rules: ["aws-access-token"],
    config: new Uint8Array(0),
    ignoreFiles: ["config/app.env:aws-access-token:1", new Uint8Array(0)],
    baseline: "[]",
  };
  await using engine: Engine = await createEngine(options);
  const rules: readonly Rule[] = engine.rules;
  const scan: ScanOptions = { path: new Uint8Array([0x61]), signal: AbortSignal.timeout(1_000), timeoutMs: 5_000, redaction: 50 };
  const result: ScanResult = await engine.scanBytes(Buffer.from("text"), scan);
  const usage: Usage = result.usage;
  const records: number = usage.findingRecords;
  for (const finding of result.findings) {
    const json: FindingJSON = finding.toJSON();
    const bytes: Uint8Array<ArrayBuffer> = finding.secretBytes();
    const text: string = finding.secret + finding.match + finding.line;
    const range: readonly [number, number] | null = finding.secretRange;
    const path: string | Uint8Array | undefined = finding.path;
    const fingerprint: string | Uint8Array = finding.fingerprint;
    const last: number = finding.lastLine + finding.lastColumn + json.lastLine;
    console.log(json.ruleId, bytes.length, text.length, range, path, fingerprint, last, rules.length, records);
    for (const required of finding.required) {
      const helper: RequiredFinding = required;
      const helperJson: RequiredFindingJSON = helper.toJSON();
      const helperText: string = helper.secret + helper.match + helper.line;
      console.log(helperJson.ruleId, helper.secretBytes().length, helperText.length, helper.matchRange, helper.lastLine, helperJson.lastColumn);
    }
    const listed: readonly RequiredFindingJSON[] = json.required;
    console.log(listed.length);
  }
  const first: Finding | undefined = (await engine.scanText("text")).findings[0];
  console.log(first?.ruleId, version);
  const maskedText: string = redactText("text", result.findings);
  const maskedBytes: Uint8Array<ArrayBuffer> = redactText(Buffer.from("text"), result.findings, 50);
  const either: string | Uint8Array = redactText(Math.random() > 0.5 ? "text" : new Uint8Array(1), result.findings.map((finding) => finding.toJSON()));
  console.log(maskedText, maskedBytes.length, either.length);
  try {
    await createEngine({ rules: ["x"] });
  } catch (error) {
    if (error instanceof ConfigError) {
      const kind: ConfigErrorKind = error.kind;
      console.log(kind);
    } else if (error instanceof LibraryError) {
      const kind: LibraryErrorKind = error.kind;
      console.log(kind);
    } else if (error instanceof BudgetExceededError) {
      const name: BudgetName = error.budget;
      const termination: Termination = error.termination;
      console.log(name, termination, error.usage.workUnits);
    } else if (isRustleaksError(error)) {
      const code: RustleaksErrorCode = error.code;
      console.log(code);
    }
  }
  // @ts-expect-error the code of an error comes from its class.
  console.log(new RustleaksError("m", "ERR_RUSTLEAKS_BUSY").code);
  // @ts-expect-error scanText takes a string.
  await engine.scanText(new Uint8Array(1));
  // @ts-expect-error base64Mode is one of two strings.
  await engine.scanText("x", { base64Mode: "url" });
  // @ts-expect-error redactText returns a string for a string.
  const notBytes: Uint8Array = redactText("text", []);
  console.log(notBytes);
  // @ts-expect-error findings are read-only.
  result.findings.push(first);
  // @ts-expect-error a finding's fields are read-only.
  first.ruleId = "other";
  // @ts-expect-error the required findings are read-only.
  first?.required.push(first.required[0]);
  await engine.close();
}

void main();
