// Emulates a program with the WebAssembly module in Node: node run.mjs MODULE PROGRAM [OPTIONS-JSON] > report.json
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { emulate } from "./speakeasy.js";

const [modulePath, programPath, options = "{}"] = process.argv.slice(2);
const module = new WebAssembly.Module(readFileSync(modulePath));
const { report, errors } = emulate(
  module,
  new Uint8Array(readFileSync(programPath)),
  { filename: basename(programPath), ...JSON.parse(options) },
  (message) => console.error(message),
);
if (report) {
  console.log(JSON.stringify(report));
}
errors.forEach((error) => console.error(`error: ${error}`));
process.exitCode = errors.length ? 1 : 0;
