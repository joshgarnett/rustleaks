import { summarize, type Summary } from "smoke";

const summary: Summary = summarize("node");
const bytes: number = summary.bytes;
console.log(bytes, summary.text);

// @ts-expect-error summarize takes a string.
summarize(1);
