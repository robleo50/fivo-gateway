import { runCli } from './cli';

runCli(process.argv.slice(2), {
  env: process.env,
  out: (line) => process.stdout.write(`${line}\n`),
  err: (text) => process.stderr.write(text),
  stdin: process.stdin,
}).then(
  (code) => process.exit(code),
  (error: unknown) => {
    process.stderr.write(`fivo-gateway: ${error instanceof Error ? error.message : 'failed'}\n`);
    process.exit(1);
  },
);
