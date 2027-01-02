/**
 * Scans text and bytes for secrets in process, with the rules of the
 * `rustleaks` command. Build an engine with {@link createEngine}, scan with
 * `scanText` or `scanBytes`, and close it when you are done:
 *
 * ```js
 * const { createEngine } = require("rustleaks");
 *
 * async function scan(text) {
 *   const engine = await createEngine();
 *   try {
 *     const { findings } = await engine.scanText(text, { path: "config/app.env" });
 *     for (const finding of findings) {
 *       console.log(`${finding.path}:${finding.startLine} ${finding.ruleId}`);
 *     }
 *   } finally {
 *     await engine.close();
 *   }
 * }
 * ```
 *
 * {@link redactText} masks the secrets of findings in the scanned text, for
 * text that you log or store.
 *
 * The guide is the README of the package, also at
 * https://github.com/joshgarnett/rustleaks/blob/main/bindings/node/README.md.
 *
 * @packageDocumentation
 */

export { createEngine } from "./engine";
export {
  BudgetExceededError,
  BusyError,
  ClosedError,
  ConfigError,
  IncompleteScanError,
  InputTooLargeError,
  isRustleaksError,
  LibraryError,
  ResultTooLargeError,
  RustleaksError,
  ScanCancelledError,
  ScanTimeoutError,
  TextEncodingError,
} from "./errors";
export type {
  BudgetExceededErrorDetails,
  ConfigErrorDetails,
  ConfigErrorKind,
  IncompleteScanErrorDetails,
  InputTooLargeErrorDetails,
  LibraryErrorDetails,
  LibraryErrorKind,
  ResultTooLargeErrorDetails,
  RustleaksErrorCode,
  Termination,
  TextEncodingErrorDetails,
} from "./errors";
export { builtinRulesSha256, version } from "./loader";
export { redactText } from "./redact";
export type {
  Base64Mode,
  Budget,
  BudgetName,
  DetectionOptions,
  Engine,
  EngineOptions,
  Finding,
  FindingJSON,
  RequiredFinding,
  RequiredFindingJSON,
  Rule,
  ScanOptions,
  ScanResult,
  Usage,
} from "./types";
