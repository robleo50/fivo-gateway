/**
 * The WebAssembly build of ONNX Runtime. `build.mjs` replaces this module with one that holds
 * the runtime itself; from the source (tsx, a unit test) there is none, and the second look
 * then answers `failed`.
 */
import type * as Ort from 'onnxruntime-web';

export type Runtime = typeof Ort;

export function loadRuntime(): Runtime {
  throw new Error('the model runtime is only in the built gateway');
}
