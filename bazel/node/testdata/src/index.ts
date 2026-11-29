import { greeting } from "./greeting";

export { greeting };

export interface Summary {
  readonly bytes: number;
  readonly text: string;
}

// Uses a Node type, so the build needs @types/node.
export function summarize(text: string): Summary {
  return { bytes: Buffer.byteLength(text, "utf8"), text: greeting(text) };
}
