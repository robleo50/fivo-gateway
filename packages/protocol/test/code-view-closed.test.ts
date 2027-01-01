import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { ENGINE_READS, SAFE_VIEW_INVENTORY, readJsonSchema } from '../src/index';
import { safeText } from '../src/safe-view';
import { safeReadResult } from '../src/safe-view-inventory';
import { plantedSample } from '../src/safe-view-plants';

// M38 C1b: with a closed view nothing changes. The fixture holds the SHA-256 of the whole filtered
// answer of every read, and of scripts, SQL, templates and settings, as the filter gave them on
// the commit before the code view (a7fd16e8, recorded with this same file). All text is made up.
// M40 S1 recorded read.engine_database again: its schema has the optional `login` since; without
// that field the answer has the hash of before.

const NOW = (): number => Date.UTC(2026, 11, 28, 12);
const sha = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex');

const TEXTS: Record<string, string[]> = {
  code: [
    "var t = 'LAB_RESULTS'; // sends glucose\nif (msg['PID']['PID.5'].toString() == 'QUORVATH') return 12345678;",
    "/* made up */ var q = 'SELECT A FROM T WHERE B = \\'x\\''; var r = /ab+c/g; var n = `x ${t} y`;",
    "var s = 'unfinished",
    'logger.info("sent to /data/out/" + $("folder") + ".hl7");',
  ],
  sql: [
    "SELECT PATIENT_ID, 'GLU' FROM LAB_RESULTS -- made up\nWHERE DOB = '1931-02-03' AND X = ${id}",
    'INSERT INTO T (A) VALUES (1234567)',
  ],
  template: [
    '<b>Result ${name}</b><!-- made up --><p>Dear Zimbleton</p>',
    'MSH|^~\\&|A|B\rPID|1||',
  ],
  html: [
    '<html><body><h1 title="Glucose">Report</h1><img src="data:image/png;base64,AAAA"/></body></html>',
  ],
  folder: ['/data/out/${name}', 'C:\\made\\up\\Zimbleton Quorvath'],
  label: ['Glucose panel', 'QUORVATH, ZIMBLETON'],
  setting: ['LLP', 'UTF-8', 'something else'],
};

export function closedAnswers(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const { command } of ENGINE_READS) {
    const kinds = SAFE_VIEW_INVENTORY[command] ?? {};
    // A sample of planted patient-like text, and one with plain text everywhere.
    for (const planted of [true, false]) {
      const { value } = plantedSample(readJsonSchema(command), (path) =>
        planted ? kinds[path] : undefined,
      );
      const answer = safeReadResult(command, value as Record<string, unknown>, NOW);
      out[`${command} ${planted ? 'planted' : 'plain'}`] = sha(answer);
    }
  }
  for (const [kind, texts] of Object.entries(TEXTS))
    texts.forEach((text, index) => {
      out[`${kind} ${index}`] = sha(safeText(text, kind as Parameters<typeof safeText>[1], NOW));
    });
  return out;
}

describe('a closed code view', () => {
  it('gives every read and text byte for byte as before the code view', () => {
    const found = closedAnswers();
    const url = new URL('./fixtures/closed-view-answers.json', import.meta.url);
    const recorded = JSON.parse(readFileSync(url, 'utf8')) as Record<string, string>;
    expect(Object.keys(recorded).length).toBeGreaterThan(60);
    expect(found).toEqual(recorded);
    process.stdout.write(`[m38-c1b] closed: ${Object.keys(recorded).length} answers unchanged\n`);
  });
});
