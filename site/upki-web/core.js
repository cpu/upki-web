// Loads the WebAssembly core and exposes its one entry point.
//
// The core takes an operation name, a JSON parameter object and an optional binary blob, and
// returns JSON. See `Session::call` in src/session.rs for the operations.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * @param {string | URL} url where the module is served from
 * @returns {Promise<(op: string, params?: object, blob?: Uint8Array) => any>}
 */
export async function loadCore(url) {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`could not load ${url}: HTTP ${response.status}`);
  }
  // Instantiated from bytes rather than streamed, so that hosts serving .wasm with the wrong
  // Content-Type still work.
  return instantiateCore(await response.arrayBuffer());
}

/**
 * @param {BufferSource} module the compiled core itself
 * @returns {Promise<(op: string, params?: object, blob?: Uint8Array) => any>}
 */
export async function instantiateCore(module) {
  let panic = null;
  const imports = {
    env: {
      // The core reports a panic here just before it traps.
      upki_log(ptr, len) {
        panic = decoder.decode(new Uint8Array(wasm.memory.buffer, ptr, len));
        console.error(panic);
      },
    },
  };
  const { instance } = await WebAssembly.instantiate(module, imports);
  const wasm = instance.exports;

  // Copies bytes into the module's memory. The view is created after allocating, because
  // growing the memory detaches earlier views.
  const lend = (bytes) => {
    if (bytes.length === 0) return [0, 0];
    const ptr = wasm.upki_alloc(bytes.length);
    new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
    return [ptr, bytes.length];
  };

  return function call(op, params = {}, blob = new Uint8Array()) {
    if (panic !== null) {
      throw new Error(`the page's core stopped after an internal error: ${panic}`);
    }
    let args, length;
    try {
      args = [lend(encoder.encode(op)), lend(encoder.encode(JSON.stringify(params))), lend(blob)];
      length = wasm.upki_call(...args.flat());
    } catch (trap) {
      // The module's state is undefined after a trap, so nothing is freed and `panic` stays
      // set to refuse further calls.
      panic ??= String(trap);
      throw new Error(`internal error: ${panic}`);
    }
    for (const [ptr, len] of args) {
      if (len > 0) wasm.upki_free(ptr, len);
    }
    const json = decoder.decode(new Uint8Array(wasm.memory.buffer, wasm.upki_response(), length));
    const result = JSON.parse(json);
    if ("error" in result) throw new Error(result.error);
    return result.ok;
  };
}
