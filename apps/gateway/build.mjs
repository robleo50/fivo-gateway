// Bundles the gateway into one file, dist/fivo-gateway.cjs. Run through
// `pnpm --filter @fivo/gateway build`.
//
// The second look (src/second-look) needs the WebAssembly build of ONNX Runtime. The plugin
// below puts it into the same file, so the Linux image, the Linux install and the Windows
// executable stay one file each and nothing is unpacked or loaded from a folder at run time:
//   - the .wasm file, compressed, as text;
//   - its loader script twice: once as code, once as text for the runtime's own worker thread.
// The loader finds its own file by address in the original; here there is no such file, so a few
// exact places are replaced. The package's version is pinned, and a place that is not found
// exactly once stops the build.
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';
import { build } from 'esbuild';

const app = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

/** The most memory the runtime may take, in pages of 64 KiB: 1.5 GiB. */
const MAX_PAGES = 24_576;

function replaceOnce(text, from, to) {
  if (text.split(from).length !== 2) throw new Error(`onnxruntime-web changed: ${from}`);
  return text.replace(from, () => to);
}

/** The loader script as CommonJS, without a file of its own. */
export function loaderScript(source) {
  const end = source.indexOf('export default ortWasmThreaded;');
  if (end === -1) throw new Error('onnxruntime-web changed: no export');
  let text = source.slice(0, end);
  text = replaceOnce(
    text,
    'const {createRequire:a}=await import("module");var require=a(import.meta.url),ba=',
    'var ba=',
  );
  text = replaceOnce(
    text,
    'new Worker(new URL(import.meta.url),{type:"module",workerData:"em-pthread",name:"em-pthread"})',
    // stdout and stderr: what the runtime prints in its thread is kept from both.
    'new Worker(h.fivoThreadScript,{eval:true,stdout:true,stderr:true,workerData:"em-pthread",name:"em-pthread"})',
  );
  text = replaceOnce(text, 'initial:256,maximum:65536,', `initial:256,maximum:${MAX_PAGES},`);
  // What is left of its own address: where its folder is, and where the .wasm file would be. Both
  // go unused, because the runtime is handed the file's bytes.
  text = text.replaceAll('import.meta.url', '""');
  if (/import\.meta|import\(/.test(text)) throw new Error('onnxruntime-web changed: an import');
  return text;
}

export function secondLookRuntime() {
  return {
    name: 'second-look-runtime',
    setup(builder) {
      const main = require.resolve('onnxruntime-web');
      const dist = path.dirname(main);
      builder.onLoad({ filter: /second-look[\\/]runtime\.ts$/ }, () => {
        const wasm = fs.readFileSync(path.join(dist, 'ort-wasm-simd-threaded.wasm'));
        const packed = zlib.brotliCompressSync(wasm, {
          params: {
            [zlib.constants.BROTLI_PARAM_QUALITY]: 9,
            [zlib.constants.BROTLI_PARAM_LGWIN]: 24,
            [zlib.constants.BROTLI_PARAM_SIZE_HINT]: wasm.length,
          },
        });
        const loader = loaderScript(
          fs.readFileSync(path.join(dist, 'ort-wasm-simd-threaded.mjs'), 'utf8'),
        );
        return {
          loader: 'js',
          resolveDir: app,
          contents: `
            import zlib from 'node:zlib';
            const packed = ${JSON.stringify(packed.toString('base64'))};
            const thread = ${JSON.stringify(`${loader}\nortWasmThreaded();`)};
            export const loadRuntime = () => {
              const start = require('second-look-loader');
              globalThis.fivoSecondLookLoader = (options) =>
                start({ ...options, fivoThreadScript: thread });
              const ort = require('onnxruntime-web');
              ort.env.wasm.wasmBinary = zlib.brotliDecompressSync(Buffer.from(packed, 'base64'));
              return ort;
            };`,
        };
      });
      builder.onResolve({ filter: /^second-look-loader$/ }, () => ({
        path: 'loader',
        namespace: 'second-look',
      }));
      builder.onLoad({ filter: /.*/, namespace: 'second-look' }, () => ({
        loader: 'js',
        contents: `${loaderScript(
          fs.readFileSync(path.join(dist, 'ort-wasm-simd-threaded.mjs'), 'utf8'),
        )}\nmodule.exports = ortWasmThreaded;`,
      }));
      builder.onLoad({ filter: /ort\.node\.min\.js$/ }, (args) => ({
        loader: 'js',
        contents: replaceOnce(
          fs.readFileSync(args.path, 'utf8'),
          '(await import(/*webpackIgnore:true*/ /*@vite-ignore*/e)).default',
          'globalThis.fivoSecondLookLoader',
        ),
      }));
    },
  };
}

/** The options of the gateway's bundle; a test bundles its own entry with the same ones. */
export function bundleOptions(entry, outfile) {
  return {
    entryPoints: [entry],
    outfile,
    bundle: true,
    platform: 'node',
    target: 'node26',
    format: 'cjs',
    external: ['bufferutil', 'utf-8-validate', 'pg-native', 'pg-cloudflare'],
    plugins: [secondLookRuntime()],
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await build({
    ...bundleOptions(path.join(app, 'src', 'main.ts'), path.join(app, 'dist', 'fivo-gateway.cjs')),
    logLevel: 'info',
  });
}
