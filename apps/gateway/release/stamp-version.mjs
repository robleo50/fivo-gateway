// Writes the release's version into the gateway source before the release workflow builds
// it, so `fivo-gateway version`, the gateway.started log line, the link hello and the
// Gateways tab report the tag that was released (gateway-v1.2.3 -> 1.2.3).
//
//   node stamp-version.mjs gateway-v1.2.3 [<path to src/cli.ts>]
//
// The source tree keeps the last released version. The line must be found exactly once,
// or nothing is written and the build stops.
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const fail = (message) => {
  process.stderr.write(`stamp-version: ${message}\n`);
  process.exit(1);
};

const tag = process.argv[2];
const file = process.argv[3] ?? path.join(here, '..', 'src', 'cli.ts');
const match = /^gateway-v(\d+\.\d+\.\d+)$/.exec(tag ?? '');
if (!match) fail('usage: stamp-version.mjs gateway-v1.2.3 [<cli.ts>]');
const version = match[1];

const line = /^export const VERSION = '[0-9A-Za-z.+-]+';$/gm;
const source = fs.readFileSync(file, 'utf8');
const found = source.match(line) ?? [];
if (found.length !== 1) fail(`expected one VERSION line in ${file}, found ${found.length}`);
fs.writeFileSync(file, source.replace(line, `export const VERSION = '${version}';`));
process.stdout.write(`stamp-version: ${path.basename(file)} now reports ${version}\n`);
