// Writes the release's hashes into the installers. The release workflow runs it once the
// assets are built; the installer tests run it with made-up files.
//
//   node pin-installers.mjs --assets <folder> --version gateway-v1.2.3 \
//        --image-digest sha256:<64 hex> --out <folder> [--require-signature]
//
// <folder> holds the six release files named below. The filled install.ps1 and install.sh
// go to --out; the source files are not changed. A placeholder left unfilled is an error.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const flag = (name) => {
  const at = args.indexOf(name);
  return at === -1 ? undefined : args[at + 1];
};
const fail = (message) => {
  process.stderr.write(`pin-installers: ${message}\n`);
  process.exit(1);
};

const assets = flag('--assets');
const version = flag('--version');
const digest = flag('--image-digest');
const out = flag('--out');
if (!assets || !version || !digest || !out) {
  fail('usage: --assets <folder> --version <tag> --image-digest sha256:<hex> --out <folder>');
}
if (!/^gateway-v\d+\.\d+\.\d+$/.test(version)) fail('the version looks like gateway-v1.2.3');
if (!/^sha256:[0-9a-f]{64}$/.test(digest)) fail('the image digest looks like sha256:<64 hex>');

const sha256 = (name) => {
  const file = path.join(assets, name);
  if (!fs.existsSync(file)) fail(`missing ${name} in ${assets}`);
  return createHash('sha256').update(fs.readFileSync(file)).digest('hex');
};
const values = {
  '@@VERSION@@': version,
  '@@SHA256_WINDOWS_EXE@@': sha256('fivo-gateway-windows-x64.exe'),
  '@@SHA256_SERVICE_EXE@@': sha256('fivo-gateway-service.exe'),
  '@@SHA256_SERVICE_XML@@': sha256('fivo-gateway-service.xml'),
  '@@SHA256_LINUX_CJS@@': sha256('fivo-gateway-linux-x64.cjs'),
  // The updaters (M8f): installed files like the others, so pinned like the others.
  '@@SHA256_UPDATE_RUNNER_SH@@': sha256('update-runner.sh'),
  '@@SHA256_UPDATE_RUNNER_PS1@@': sha256('update-runner.ps1'),
  '@@IMAGE_DIGEST@@': digest,
};

fs.mkdirSync(out, { recursive: true });
for (const [source, name] of [
  [path.join(here, '..', 'windows', 'install.ps1'), 'install.ps1'],
  [path.join(here, '..', 'linux', 'install.sh'), 'install.sh'],
]) {
  let text = fs.readFileSync(source, 'utf8');
  for (const [placeholder, value] of Object.entries(values)) {
    // Each placeholder is assigned once; the same text in a comment or a check is left.
    const assigned = `'${placeholder}'`;
    if (text.split(assigned).length === 2) text = text.replace(assigned, `'${value}'`);
  }
  if (name === 'install.ps1' && args.includes('--require-signature')) {
    const off = '$RequireSignature = $false # @@REQUIRE_SIGNATURE@@';
    if (!text.includes(off)) fail('install.ps1 has no signature switch to turn on');
    text = text.replace(off, '$RequireSignature = $true');
  }
  const left = text.match(/'@@[A-Z0-9_]+@@'/g);
  if (left) fail(`${name}: not filled: ${[...new Set(left)].join(', ')}`);
  fs.writeFileSync(path.join(out, name), text);
  process.stdout.write(`pinned ${name} for ${version}\n`);
}
