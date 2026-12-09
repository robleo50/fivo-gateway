import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { MirthResponse } from './client';
import { toShape } from './shape';
import type { Shape } from './shape';

export interface RecorderOptions {
  outDir: string;
  phase: 'a' | 'b';
  target: string;
  fingerprint: string;
  serverId: string;
  /** Credential values. No file is written if its text would contain one of them. */
  secrets: readonly string[];
}

interface CallRow {
  name: string;
  method: string;
  path: string;
  status: number;
  connectMs: number;
  responseMs: number;
}

const CALL_NAME = /^[a-z0-9][a-z0-9-]{0,79}$/;
/** A plain media type such as application/json: fixed by the server software, not by data. */
const MEDIA_TYPE = /^[a-z]+\/[a-z0-9.+-]+$/;
/** Headers whose presence is worth knowing but whose value is never written. */
const PRESENCE_HEADERS = ['set-cookie', 'location', 'www-authenticate'] as const;

const round = (ms: number): number => Math.round(ms * 10) / 10;

/**
 * Writes one shape file per call and a summary. It records shapes, never values: bodies go
 * through `toShape`, the path is the allow-list template, and only fixed headers are kept.
 */
export class Recorder {
  readonly #options: RecorderOptions;
  readonly #calls: CallRow[] = [];
  readonly #notes: string[] = [];

  constructor(options: RecorderOptions) {
    this.#options = options;
    mkdirSync(options.outDir, { recursive: true });
  }

  /** Records one call under `<out>/<name>.json`. */
  record(name: string, response: MirthResponse): void {
    if (!CALL_NAME.test(name)) throw new Error('call names are lower-case letters, digits, dashes');
    const headers: Record<string, string> = {};
    const contentType = response.headers['content-type'];
    if (typeof contentType === 'string') {
      const mediaType = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
      headers['content-type'] = MEDIA_TYPE.test(mediaType) ? mediaType : '<other>';
    }
    for (const header of PRESENCE_HEADERS) {
      if (response.headers[header] !== undefined) headers[header] = '<present>';
    }
    const { bodyKind, shape } = describeBody(response);
    const row: CallRow = {
      name,
      method: response.call.method,
      path: response.call.path,
      status: response.status,
      connectMs: round(response.connectMs),
      responseMs: round(response.responseMs),
    };
    this.#calls.push(row);
    this.#write(
      `${name}.json`,
      JSON.stringify(
        {
          call: name,
          allowListEntry: response.call.id,
          method: row.method,
          path: row.path,
          query: response.call.query,
          status: row.status,
          headers,
          timing: { connectMs: row.connectMs, responseMs: row.responseMs },
          bodyKind,
          shape,
        },
        null,
        2,
      ) + '\n',
    );
  }

  /**
   * Adds a line to the summary. Callers pass only text they built from counts, booleans and
   * values checked against a fixed list; never text taken from a response.
   */
  note(text: string): void {
    this.#notes.push(text);
  }

  /** Writes `<out>/summary.md`. `failure` is the probe's own error text, if the run failed. */
  finish(failure?: string): void {
    const o = this.#options;
    const lines = [
      `# Probe summary: phase ${o.phase.toUpperCase()}`,
      '',
      `- Target: ${o.target}`,
      `- Pinned certificate SHA-256: ${o.fingerprint}`,
      `- Expected server id: ${o.serverId}`,
      `- Result: ${failure === undefined ? 'completed' : `FAILED: ${failure}`}`,
      '',
      '## Calls',
      '',
      '| #   | Call | Method | Path | Status | Connect ms | Response ms |',
      '| --- | ---- | ------ | ---- | ------ | ---------- | ----------- |',
      ...this.#calls.map(
        (c, i) =>
          `| ${i + 1} | ${c.name} | ${c.method} | ${c.path} | ${c.status} | ${c.connectMs} | ${c.responseMs} |`,
      ),
      '',
      '## Observations and quirks',
      '',
      ...(this.#notes.length === 0 ? ['- none'] : this.#notes.map((note) => `- ${note}`)),
      '',
    ];
    // The summary is the probe's own text. Blanking a credential value in it, rather than
    // refusing to write it, keeps the reason for a failed run on disk.
    this.#write('summary.md', this.#redact(lines.join('\n')));
  }

  get calls(): readonly CallRow[] {
    return this.#calls;
  }

  get notes(): readonly string[] {
    return this.#notes;
  }

  #redact(text: string): string {
    let out = text;
    for (const secret of this.#options.secrets) {
      if (secret !== '') out = out.split(secret).join('<redacted>');
    }
    return out;
  }

  #write(file: string, text: string): void {
    for (const secret of this.#options.secrets) {
      if (secret !== '' && text.includes(secret)) {
        throw new Error(`refused to write ${file}: the text would contain a credential value`);
      }
    }
    writeFileSync(path.join(this.#options.outDir, file), text, 'utf8');
  }
}

function describeBody(response: MirthResponse): { bodyKind: string; shape: Shape } {
  if (response.body === '') return { bodyKind: 'empty', shape: null };
  const contentType = String(response.headers['content-type'] ?? '');
  if (contentType.includes('json')) {
    try {
      return { bodyKind: 'json', shape: toShape(JSON.parse(response.body)) };
    } catch {
      return { bodyKind: 'unparseable-json', shape: toShape(response.body) };
    }
  }
  return { bodyKind: 'text', shape: toShape(response.body) };
}
