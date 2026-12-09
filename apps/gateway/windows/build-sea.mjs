// Builds the gateway as a Node single executable application (dist/fivo-gateway.exe on
// Windows). Run through `pnpm --filter @fivo/gateway build:sea`, which bundles first.
// The executable embeds the Node that runs this script, so build it with the pinned Node.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const app = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(app, 'dist');
const exe = path.join(dist, process.platform === 'win32' ? 'fivo-gateway.exe' : 'fivo-gateway');
const blob = path.join(dist, 'sea-prep.blob');
const config = path.join(dist, 'sea-config.json');

fs.writeFileSync(
  config,
  JSON.stringify({
    main: path.join(dist, 'fivo-gateway.cjs'),
    output: blob,
    disableExperimentalSEAWarning: true,
  }),
);
execFileSync(process.execPath, ['--experimental-sea-config', config], { stdio: 'inherit' });
fs.copyFileSync(process.execPath, exe);
const postject = path.join(app, 'node_modules', 'postject', 'dist', 'cli.js');
execFileSync(
  process.execPath,
  [
    postject,
    exe,
    'NODE_SEA_BLOB',
    blob,
    '--sentinel-fuse',
    'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2',
    ...(process.platform === 'darwin' ? ['--macho-segment-name', 'NODE_SEA'] : []),
  ],
  { stdio: 'inherit' },
);
fs.rmSync(blob);
fs.rmSync(config);

const version = execFileSync(exe, ['version'], { encoding: 'utf8' }).trim();
const megabytes = (fs.statSync(exe).size / 1024 / 1024).toFixed(1);
process.stdout.write(
  `built ${exe}\nsize: ${megabytes} MB (node ${process.version})\nversion: ${version}\n`,
);
