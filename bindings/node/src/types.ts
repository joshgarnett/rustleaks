// The public types of the package: options, rules, results and findings.
// The classes that implement Engine and Finding are internal.

/**
 * Limits for one scan. Each field is a whole number from 0 to
 * `Number.MAX_SAFE_INTEGER`, `Infinity` for no limit, or `undefined` to keep
 * the value that applies already. A scan that needs more than a limit stops
 * and rejects with {@link BudgetExceededError}; it never returns part of its
 * findings.
 *
 * A budget given to `createEngine` applies to every scan of the engine. A
 * budget given to a scan overrides the engine's budget field by field.
 *
 * Errors: a value that is not a number rejects with `TypeError`, and a
 * negative, fractional or larger number with `RangeError`. An unknown key
 * rejects with `TypeError`.
 */
export interface Budget {
  /**
   * Bytes produced by decoding base64, hex, percent and Unicode escapes.
   * Default: `Infinity`.
   */
  readonly decodedBytes?: number | undefined;
  /**
   * An internal count of detection steps. It has no fixed time cost, and
   * the count for the same input can change between releases. Default:
   * `Infinity`.
   */
  readonly workUnits?: number | undefined;
  /**
   * Finding records. The engine counts a record before its last filters, so
   * a scan can stop at this limit with fewer findings than the limit.
   * Default: 100,000.
   */
  readonly findingRecords?: number | undefined;
  /**
   * The total length of the text of every finding record, such as its
   * secret, match, line, rule ID and path. A line that several findings
   * share counts once for each finding. It is not a memory limit. Default:
   * `Infinity`.
   */
  readonly findingPayloadBytes?: number | undefined;
  /**
   * Candidate matches. Any limit here, even a large one, turns off the
   * literal-anchored search that the engine uses for some rules with
   * keywords, so those rules search more of the input and scans can take
   * longer. Default: `Infinity`.
   */
  readonly collectedSpans?: number | undefined;
  /**
   * Bytes produced by text normalization. Default: `Infinity`.
   */
  readonly normalizationBytes?: number | undefined;
}

/**
 * What one scan used, with the same fields as {@link Budget}. Each value is
 * a whole number. A scan that never reached the engine, such as one that
 * was cancelled or timed out while it waited for a worker, used nothing,
 * so every field is 0.
 */
export type Usage = { readonly [K in keyof Budget]-?: number };

/**
 * The name of a {@link Budget} field, as {@link BudgetExceededError.budget}
 * gives it.
 */
export type BudgetName = keyof Budget;

/**
 * How base64 text is found for decoding: `"compatible"`, or `"extended"`,
 * which also decodes padded URL-safe and unpadded standard base64 and
 * keeps binary output. It matters only when `decodeDepth` is above 0. See
 * `--base64-mode` in the command reference.
 */
export type Base64Mode = "compatible" | "extended";

/**
 * Options of detection, for `createEngine` and for each scan. A value given
 * to a scan applies to that scan only. An omitted or `undefined` option
 * keeps the value that applies already: the engine's value for a scan, the
 * default for an engine. `null`, an unknown key, a value of the wrong type
 * and a number out of range reject: a wrong type with `TypeError`, a value
 * out of range with `RangeError`. The error names the option. Only own
 * properties of an options object are read, each once; inherited ones are
 * ignored. Getters and Proxies work.
 */
export interface DetectionOptions {
  /**
   * How many levels of base64, hex, percent and Unicode escapes to decode,
   * a whole number from 0 to `Number.MAX_SAFE_INTEGER`. 0 does not decode.
   * Default: 0. The `rustleaks` command decodes 5 levels.
   */
  readonly decodeDepth?: number | undefined;
  /**
   * How base64 text is found for decoding; see {@link Base64Mode}.
   * Default: `"compatible"`.
   */
  readonly base64Mode?: Base64Mode | undefined;
  /**
   * The percent of each secret to hide, a whole number from 0 to 100. It
   * masks `secret`, each copy of the secret in `match`, and in `line` every
   * secret that the scan reports on that line, as `redactText` masks text.
   * 100 replaces each secret with `REDACTED`. A lower percent keeps the
   * start of each secret and replaces the rest with `...`. Default: 0.
   */
  readonly redaction?: number | undefined;
  /**
   * Whether a `rustleaks:allow` or `gitleaks:allow` comment on a line hides
   * its findings. Anyone who can write the scanned content can hide a
   * secret with one, so set it to `false` for content that other people
   * write. Default: `true`.
   */
  readonly allowComments?: boolean | undefined;
  /**
   * Limits for each scan; see {@link Budget}. Default: 100,000 finding
   * records and no other limit.
   */
  readonly budget?: Budget | undefined;
}

/**
 * Options of `createEngine`. See {@link DetectionOptions} for the
 * detection options and for how bad values reject.
 */
export interface EngineOptions extends DetectionOptions {
  /**
   * A TOML configuration, as a string or UTF-8 bytes, in the format of the
   * `rustleaks` command. Its rules replace the built-in rules, unless it
   * sets `[extend] useDefault = true`. `[extend] path` rejects with
   * {@link ConfigError}, because the package reads no files. A string with
   * a lone surrogate rejects with {@link TextEncodingError}. Bytes are
   * copied when `createEngine` is called. Default: every built-in rule.
   */
  readonly config?: string | Uint8Array | undefined;
  /**
   * The IDs of the rules to use, like `--enable-rule`: at least one and at
   * most 4,096. An empty array rejects with `RangeError`. An unknown ID or
   * more than 4,096 IDs reject with {@link ConfigError} of kind
   * `"ruleSelection"`. Default: every rule of the configuration.
   */
  readonly rules?: readonly string[] | undefined;
  /**
   * Ignore files, each a string or bytes in the `.rustleaksignore` and
   * `.gitleaksignore` format, as the `rustleaks` command reads them. Every
   * scan of the engine leaves out a finding whose `fingerprint` a line
   * names. The files add up. As in the command, a line with other than 3 or
   * 4 fields is kept as it is, and a line of 64 KiB or more ends its file.
   * The package never scans commits, so an entry with a commit,
   * `commit:file:rule:line`, never matches.
   * The package reads no files: pass their contents. A string with a lone
   * surrogate rejects with {@link TextEncodingError}. Bytes are copied when
   * `createEngine` is called. Default: none.
   */
  readonly ignoreFiles?: readonly (string | Uint8Array)[] | undefined;
  /**
   * A baseline: a JSON report of the `rustleaks` command, or of Gitleaks,
   * as a string or bytes. Every scan of the engine leaves out a finding
   * equal to an entry of the report, as `--baseline-path` does. With a
   * `redaction` above 0, the match and the secret are not compared, as
   * with `--redact`. A report that does not parse rejects with
   * {@link ConfigError} of kind `"config"`; the message gives the line
   * and column and quotes nothing of the report. Bytes are copied when
   * `createEngine` is called. Default: none.
   */
  readonly baseline?: string | Uint8Array | undefined;
  /**
   * How many scans of this engine run at once, from 1 to the size of
   * Node's thread pool. Other scans wait in order. A value above the pool
   * size rejects with `RangeError`. Default: one per CPU that the process
   * may use, up to the pool size and at most 12. The pool size is 4 unless
   * the `UV_THREADPOOL_SIZE` environment variable sets it before the pool
   * starts.
   */
  readonly workers?: number | undefined;
  /**
   * The largest input in bytes, inclusive, a whole number from 0 to
   * `Number.MAX_SAFE_INTEGER` or `Infinity` for no limit. A longer input
   * rejects with {@link InputTooLargeError}; it is never skipped. For text,
   * the limit applies to the UTF-8 bytes. Default: 10,000,000.
   */
  readonly maxInputBytes?: number | undefined;
  /**
   * The largest result in bytes, a whole number from 160 or `Infinity`.
   * The findings of a scan cross to JavaScript in one buffer of this size
   * or less, and the limit covers the whole buffer, with its 160-byte
   * header. A value below 160 rejects with `RangeError`. A scan whose
   * result is larger rejects with {@link ResultTooLargeError}. Default:
   * 67,108,864 (64 MiB).
   */
  readonly maxResultBytes?: number | undefined;
  /**
   * The most bytes that byte scans waiting for a worker may hold, a whole
   * number or `Infinity`. Each waiting byte scan holds a copy of its input.
   * A byte scan that would take the waiting copies over this bound rejects
   * with {@link BusyError}, so 0 makes byte scans reject when every worker
   * is busy. Text scans that wait keep the caller's string and are not
   * counted. Default: 67,108,864 (64 MiB).
   */
  readonly maxQueuedBytes?: number | undefined;
}

/**
 * Options of one scan. See {@link DetectionOptions} for the detection
 * options, which override the engine's values for this scan, and for how
 * bad values reject.
 */
export interface ScanOptions extends DetectionOptions {
  /**
   * The path that path rules and path allowlists test, and that findings
   * report. The package does not open it. A string must be well-formed
   * UTF-16 (a lone surrogate rejects with {@link TextEncodingError}); a
   * `Uint8Array` gives the path as bytes, for file names that are not
   * UTF-8. At most 32,768 bytes in UTF-8, or `RangeError`. An empty string
   * or an empty array means no path. Default: no path.
   */
  readonly path?: string | Uint8Array | undefined;
  /**
   * A signal that cancels the scan, whether it waits for a worker or runs.
   * The scan then rejects with {@link ScanCancelledError}, whose `cause` is
   * `signal.reason`. A signal that is already aborted rejects at once. A
   * running scan stops at the engine's next check, and a scan that
   * completes first returns its findings. Default: no signal.
   */
  readonly signal?: AbortSignal | undefined;
  /**
   * A whole number of milliseconds from 1 to 2,147,483,647. It counts from
   * the call and covers the wait for a worker, the wait for a thread of
   * Node's pool and the scan. When it passes, the scan rejects with
   * {@link ScanTimeoutError}. A running scan stops at the engine's next
   * check, so it can stop after the deadline, and a scan that completes
   * first returns its findings. A scan that waits for a pool thread
   * rejects when a thread picks it up. 0 rejects with `RangeError`,
   * because other Node APIs use 0 for no timeout. Default: no timeout.
   */
  readonly timeoutMs?: number | undefined;
}

/**
 * A rule of an engine that can report findings, as {@link Engine.rules}
 * lists it.
 */
export interface Rule {
  /** The rule ID, the value of {@link Finding.ruleId} and of the `rules` option. */
  readonly id: string;
  /** The rule's description, or an empty string. */
  readonly description: string;
  /** The rule's tags. */
  readonly tags: readonly string[];
  /**
   * The rule's keywords. The rule is tried only on input that holds one of
   * them, ignoring case, and on every input when it has none.
   */
  readonly keywords: readonly string[];
}

/**
 * An engine: compiled rules that scan text and bytes. Create one with
 * `createEngine`, reuse it for many scans, also at once, and close it with
 * `close()` or `await using`.
 *
 * Engines cannot be sent to a Worker: `postMessage` and `structuredClone`
 * throw. Create an engine in each Worker that scans.
 */
export interface Engine extends AsyncDisposable {
  /** How many scans of this engine run at once. */
  readonly workers: number;
  /** The largest input in bytes, or `Infinity` for no limit. */
  readonly maxInputBytes: number;
  /** Whether `close()` was called. */
  readonly closed: boolean;
  /**
   * The rules that can report findings, in report order, after the `rules`
   * selection.
   */
  readonly rules: readonly Rule[];
  /**
   * Scans text, encoded as UTF-8. Offsets and columns in the findings count
   * UTF-8 bytes, not characters, and `maxInputBytes` applies to the UTF-8
   * length, measured when the method is called. A waiting scan keeps the
   * string and encodes it when it starts.
   *
   * Rejects, and never throws, with: `TypeError` or `RangeError` for a bad
   * argument or option; {@link TextEncodingError} for text or a path with a
   * lone surrogate; {@link InputTooLargeError}; {@link ClosedError};
   * {@link ScanCancelledError}, {@link ScanTimeoutError} or
   * {@link BudgetExceededError} when the scan stops early;
   * {@link ResultTooLargeError}; {@link LibraryError} when the addon fails
   * inside.
   */
  scanText(input: string, options?: ScanOptions): Promise<ScanResult>;
  /**
   * Scans bytes, such as a `Buffer`. The bytes are copied before the method
   * returns, so later changes to `input` do not change the scan. A view on
   * a detached, shared or resizable buffer rejects with `TypeError`.
   *
   * Rejects with the errors of `scanText`, except
   * {@link TextEncodingError} for the input, and with {@link BusyError} when
   * every worker is busy and the waiting byte scans would hold more than
   * `maxQueuedBytes`.
   */
  scanBytes(input: Uint8Array, options?: ScanOptions): Promise<ScanResult>;
  /**
   * Closes the engine. New scans reject with {@link ClosedError}, and scans
   * waiting for a worker reject with it too. Running scans are not
   * cancelled: the Promise resolves when they have ended and the engine is
   * freed. The engine is marked closed before `close()` returns. Calling it
   * again returns the same Promise.
   */
  close(): Promise<void>;
}

/** The result of a scan that read the whole input. */
export interface ScanResult {
  /**
   * The findings in report order. An empty array means that the whole input
   * was scanned and nothing was found.
   */
  readonly findings: readonly Finding[];
  /** What the scan used. */
  readonly usage: Usage;
}

/**
 * The fields of a finding that hold no secret, as `toJSON()` returns them.
 */
export interface FindingJSON {
  /** The ID of the rule that matched. */
  readonly ruleId: string;
  /** The description of the rule, or an empty string. */
  readonly description: string;
  /**
   * The tags of the rule. A finding in decoded text also has a
   * `decoded:NAME` tag for each decoder and a `decode-depth:N` tag.
   */
  readonly tags: readonly string[];
  /**
   * The `path` option of the scan: the same string, or for a `Uint8Array`
   * path one copy made when the scan was called and shared by every finding
   * of the result. `undefined` when the scan had no path or an empty one.
   * `JSON.stringify` writes a `Uint8Array` as an object with one key per
   * byte, so convert a byte path before you write JSON.
   */
  readonly path: string | Uint8Array | undefined;
  /**
   * The fingerprint that the `rustleaks` command reports, and that ignore
   * files name: the path, the rule ID and the start line joined with `:`,
   * such as `config/app.env:aws-access-token:3`. Without a path it starts
   * with `:`. On Windows each `\` of the path is `/`. It is a string,
   * or a `Uint8Array` for a `Uint8Array` path. It holds no secret.
   */
  readonly fingerprint: string | Uint8Array;
  /** The line of the start of the match, from 1. 0 for a rule with only a path pattern. */
  readonly startLine: number;
  /**
   * The line of the end of the match, from 1, as in the reports of the
   * command. 0 for a rule with only a path pattern.
   */
  readonly endLine: number;
  /**
   * The column of the start of the match, in bytes from 1 on the first
   * line and from 2 on later lines, as in the reports of the command.
   */
  readonly startColumn: number;
  /**
   * The column of the end of the match, counted as `startColumn` is. For a
   * match that crosses the last line break of the input, the reports give
   * the start line as the end line and 0 as the end column; `lastLine` and
   * `lastColumn` give where it ends.
   */
  readonly endColumn: number;
  /**
   * The line of the last byte of the match. It is `endLine`, except for a
   * match that crosses the last line break of the input.
   */
  readonly lastLine: number;
  /**
   * The column of the last byte of the match, counted as `startColumn` is.
   * It is `endColumn`, except for a match that crosses the last line break
   * of the input.
   */
  readonly lastColumn: number;
  /**
   * The byte offsets `[start, end)` of the secret in the input, or `null`
   * when no exact range exists, as for decoded text and path-only rules.
   */
  readonly secretRange: readonly [start: number, end: number] | null;
  /** The byte offsets `[start, end)` of the match in the input, or `null`. */
  readonly matchRange: readonly [start: number, end: number] | null;
  /** The Shannon entropy of the secret. */
  readonly entropy: number;
  /**
   * The required findings, as `toJSON()` of each gives them. See
   * {@link Finding.required}.
   */
  readonly required: readonly RequiredFindingJSON[];
}

/**
 * The fields of a required finding that hold no secret, as `toJSON()`
 * returns them. They have the meaning of the fields of the same names in
 * {@link FindingJSON}.
 */
export interface RequiredFindingJSON {
  /** The ID of the required rule that matched. */
  readonly ruleId: string;
  /** The line of the start of the match, from 1. */
  readonly startLine: number;
  /** The line of the end of the match, from 1. */
  readonly endLine: number;
  /** The column of the start of the match, counted as in {@link FindingJSON.startColumn}. */
  readonly startColumn: number;
  /** The column of the end of the match, counted as `startColumn` is. */
  readonly endColumn: number;
  /** The line of the last byte of the match. */
  readonly lastLine: number;
  /** The column of the last byte of the match. */
  readonly lastColumn: number;
  /**
   * The byte offsets `[start, end)` of the secret in the input, or `null`
   * when no exact range exists, as for decoded text.
   */
  readonly secretRange: readonly [start: number, end: number] | null;
  /** The byte offsets `[start, end)` of the match in the input, or `null`. */
  readonly matchRange: readonly [start: number, end: number] | null;
}

/**
 * A match of a rule that a finding's rule needs through
 * `[[rules.required]]`, such as the AWS access key and secret access key
 * that `rustleaks.association.aws-session-token` needs. It can hold a real
 * secret. Like a {@link Finding}, it shows only the fields of
 * {@link RequiredFindingJSON} in `console.log`, `util.inspect` and
 * `JSON.stringify`; `secret`, `match` and `line` are getters over private
 * fields. With the `redaction` option, its secret is masked in all three.
 */
export interface RequiredFinding extends RequiredFindingJSON {
  /** The secret, decoded from UTF-8 with invalid bytes replaced by U+FFFD. */
  readonly secret: string;
  /** The text that the rule matched, decoded as `secret` is. */
  readonly match: string;
  /** The line that holds the match, decoded as `secret` is. */
  readonly line: string;
  /** The exact bytes of the secret, in a new array on each call. */
  secretBytes(): Uint8Array<ArrayBuffer>;
  /** The exact bytes of the match, in a new array on each call. */
  matchBytes(): Uint8Array<ArrayBuffer>;
  /** The exact bytes of the line, in a new array on each call. */
  lineBytes(): Uint8Array<ArrayBuffer>;
  /** A plain object with the fields that hold no secret. */
  toJSON(): RequiredFindingJSON;
}

/**
 * One finding. The fields of {@link FindingJSON} are own properties, so
 * `console.log`, `util.inspect`, `JSON.stringify` and object spread show
 * the rule and the position. They never show `secret`, `match` or `line`,
 * which are getters on the prototype over private fields. Findings cannot
 * be sent with `postMessage` or `structuredClone`, which throw, also for an
 * array of findings. To send one, send `toJSON()` and the byte methods.
 *
 * Findings and the input are not erased from memory when they are freed.
 */
export interface Finding extends FindingJSON {
  /** The secret, decoded from UTF-8 with invalid bytes replaced by U+FFFD. */
  readonly secret: string;
  /** The text that the rule matched, decoded as `secret` is. */
  readonly match: string;
  /**
   * The line that holds the match, decoded as `secret` is. On every line
   * after the first, it starts with the line break that ends the line
   * before it.
   */
  readonly line: string;
  /** The exact bytes of the secret, in a new array on each call. */
  secretBytes(): Uint8Array<ArrayBuffer>;
  /** The exact bytes of the match, in a new array on each call. */
  matchBytes(): Uint8Array<ArrayBuffer>;
  /** The exact bytes of the line, in a new array on each call. */
  lineBytes(): Uint8Array<ArrayBuffer>;
  /**
   * The required findings of a rule with `[[rules.required]]`, in order,
   * and empty for other rules: the matches of the rules that the finding's
   * rule needs. Some hold a real secret, such as the AWS secret access key
   * that `rustleaks.association.aws-session-token` needs, so mask them too:
   * `redactText` masks their secret ranges, and with the `redaction` option
   * their secrets are masked as the finding's is.
   */
  readonly required: readonly RequiredFinding[];
  /** A plain object with the fields that hold no secret. */
  toJSON(): FindingJSON;
}
