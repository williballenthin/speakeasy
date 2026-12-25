// Runs the WebAssembly module of Speakeasy. The module imports a few functions of WASI, and this file implements them.
const ENOSYS = 52;
const EBADF = 8;
const CLOCK_REALTIME = 0;

/**
 * Emulate a program in a new instance of the module.
 *
 * @param {WebAssembly.Module} module
 * @param {Uint8Array} program
 * @param {{filename: string, argv?: string, arch?: string, config?: object}} options
 * @param {(message: string) => void} onLog called for each log message while the emulation runs
 * @returns {{report: object | null, errors: string[]}}
 */
export function emulate(module, program, options, onLog) {
  const decoder = new TextDecoder();
  let memory;
  let stderr = "";
  const view = () => new DataView(memory.buffer);
  const read = (address, size) => decoder.decode(new Uint8Array(memory.buffer, address >>> 0, size));

  const wasi = {
    clock_time_get(id, _precision, result) {
      const milliseconds = id === CLOCK_REALTIME ? Date.now() : performance.now();
      view().setBigUint64(result, BigInt(Math.round(milliseconds * 1e6)), true);
      return 0;
    },
    random_get(address, size) {
      const bytes = new Uint8Array(memory.buffer, address >>> 0, size);
      for (let start = 0; start < size; start += 65536) {
        crypto.getRandomValues(bytes.subarray(start, start + 65536));
      }
      return 0;
    },
    fd_write(_file, vectors, count, result) {
      let written = 0;
      for (let i = 0; i < count; i++) {
        const address = view().getUint32(vectors + 8 * i, true);
        const size = view().getUint32(vectors + 8 * i + 4, true);
        stderr += read(address, size);
        written += size;
      }
      view().setUint32(result, written, true);
      return 0;
    },
    environ_sizes_get(count, size) {
      view().setUint32(count, 0, true);
      view().setUint32(size, 0, true);
      return 0;
    },
    environ_get: () => 0,
    fd_prestat_get: () => EBADF,
    proc_exit(code) {
      throw new Error(`the module exited with code ${code}`);
    },
  };
  const imports = { wasi_snapshot_preview1: {}, speakeasy: { log: (address, size) => onLog(read(address, size)) } };
  for (const { module: namespace, name } of WebAssembly.Module.imports(module)) {
    if (namespace === "wasi_snapshot_preview1") {
      imports[namespace][name] = wasi[name] ?? (() => ENOSYS);
    }
  }

  const { exports } = new WebAssembly.Instance(module, imports);
  memory = exports.memory;
  exports._initialize?.();
  const copy = (bytes) => {
    const address = exports.allocate(bytes.length);
    new Uint8Array(memory.buffer, address >>> 0, bytes.length).set(bytes);
    return address;
  };
  const text = new TextEncoder().encode(JSON.stringify(options));
  try {
    const result = BigInt.asUintN(64, exports.emulate(copy(program), program.length, copy(text), text.length));
    return JSON.parse(read(Number(result >> 32n), Number(result & 0xffffffffn)));
  } catch (error) {
    // A panic writes its message to stderr and then stops the module with a trap.
    return { report: null, errors: [stderr.trim() || String(error)] };
  }
}
