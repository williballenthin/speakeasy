// Emulates a program with the module: node run.mjs MODULE PROGRAM [OPTIONS] > report.json
//
// OPTIONS is JSON, see `Options` in src/lib.rs. The log goes to stderr.
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { WASI } from "node:wasi";

const [modulePath, programPath, options = "{}"] = process.argv.slice(2);
const wasi = new WASI({ version: "preview1" });
const read = (address, size) => Buffer.from(instance.exports.memory.buffer, address >>> 0, size).toString();
const { instance } = await WebAssembly.instantiate(readFileSync(modulePath), {
  ...wasi.getImportObject(),
  speakeasy: { log: (address, size) => console.error(read(address, size)) },
});
wasi.initialize(instance);

const { allocate, emulate, memory } = instance.exports;
const copy = (data) => {
  const address = allocate(data.length);
  Buffer.from(memory.buffer, address >>> 0, data.length).set(data);
  return [address, data.length];
};
const text = JSON.stringify({ filename: basename(programPath), ...JSON.parse(options) });
const result = BigInt.asUintN(64, emulate(...copy(readFileSync(programPath)), ...copy(Buffer.from(text))));
const { report, errors } = JSON.parse(read(Number(result >> 32n), Number(result & 0xffffffffn)));
if (report) {
  console.log(JSON.stringify(report));
}
errors.forEach((error) => console.error(`error: ${error}`));
process.exitCode = errors.length ? 1 : 0;
