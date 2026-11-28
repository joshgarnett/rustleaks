// Declarations of the stand-in rustleaks package. See index.js.

export declare class RustleaksError extends Error {
  readonly code: string;
}
export declare class LibraryError extends RustleaksError {
  readonly kind: "packageMissing" | "unsupportedPlatform" | "loadFailed" | "versionMismatch";
}
export interface Rule {
  readonly id: string;
}
export interface Finding {
  readonly ruleId: string;
  readonly startLine: number;
}
export interface ScanResult {
  readonly findings: readonly Finding[];
}
export interface Engine {
  readonly closed: boolean;
  readonly rules: readonly Rule[];
  scanText(input: string): Promise<ScanResult>;
  close(): Promise<void>;
}
export declare function createEngine(): Promise<Engine>;
export declare function isRustleaksError(value: unknown): value is RustleaksError;
