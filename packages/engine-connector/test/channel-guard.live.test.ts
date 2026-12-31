/**
 * M35: a channel write against real engines. Skipped unless it is pointed at local, throwaway
 * containers of Mirth Connect 4.5.2 or OIE 4.7.0, never at anything else:
 *
 *   GUARD_ENGINES='[{"name":"<label>","url":"https://127.0.0.1:<port>","password":"<admin>"}]'
 *   pnpm --filter @fivo/engine-connector exec vitest run test/channel-guard.live.test.ts
 *
 * It makes, changes and deletes channels of its own (made up) and refuses any address but
 * `https://127.0.0.1:<port>`. For each case it prints what was sent (path and query, never a
 * body) and the revision and text before and after. A clock that is minutes off is the
 * container's own (a preloaded clock_gettime); the test only prints the difference.
 */
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  MirthClient,
  RuntimeAllowList,
  definitionJsonToXml,
  runBackup,
  runChannelSave,
  runDefinitionUpdate,
} from '../src/index';
import type { ReadTransport, RequestSpec } from '../src/index';
import { changeTimeOf } from '../src/writes/channel-guard';
import { withTime } from './helpers/engine-time-rule';

interface Target {
  name: string;
  url: string;
  password: string;
}
const targets = (JSON.parse(process.env.GUARD_ENGINES ?? '[]') as Target[]).filter((one) =>
  /^https:\/\/127\.0\.0\.1:\d+$/.test(one.url),
);
const MAX = 3 * 1024 * 1024;
const LIMITS = { maxDefinitionBytes: MAX };
type Json = Record<string, unknown>;
const base = JSON.parse(
  gunzipSync(
    readFileSync(
      path.join(import.meta.dirname, 'fixtures', 'definition-xml-4.5.2', 'no-destination.json.gz'),
    ),
  ).toString('utf8'),
) as { channel: Json };

const fingerprintOf = (url: string): Promise<string> =>
  new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: '127.0.0.1',
      port: Number(new URL(url).port),
      rejectUnauthorized: false,
    });
    socket.once('secureConnect', () => {
      const print = socket.getPeerCertificate().fingerprint256;
      socket.destroy();
      resolve(print);
    });
    socket.once('error', reject);
  });

describe.skipIf(targets.length === 0).concurrent('a guarded write on throwaway engines', () => {
  it.each(targets)('$name', { timeout: 90_000 }, async ({ name, url, password }) => {
    const client = new MirthClient({
      target: url,
      fingerprint: await fingerprintOf(url),
      allowList: new RuntimeAllowList(),
    });
    await client.login('admin', password);
    // The setup and "somebody else": a plain request, outside the gateway's gate.
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    const login = await fetch(`${url}/api/users/_login`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'OpenAPI' },
      body: new URLSearchParams({ username: 'admin', password }),
    });
    const cookie = login.headers
      .getSetCookie()
      .map((one) => one.split(';')[0])
      .join('; ');
    const direct = async (method: string, at: string, channel?: Json) => {
      const answer = await fetch(`${url}/api${at}`, {
        method,
        headers: {
          'X-Requested-With': 'OpenAPI',
          Accept: 'application/json',
          Cookie: cookie,
          'Content-Type': 'application/xml',
        },
        ...(channel === undefined
          ? {}
          : { body: definitionJsonToXml(JSON.stringify({ channel }), MAX) }),
      });
      await answer.text();
      expect(answer.status).toBeLessThan(300);
      return Date.parse(answer.headers.get('date') ?? '');
    };

    const rows: string[] = [];
    let clock = 0;
    const run = async (options: {
      kind: 'update' | 'save';
      time: 'an hour ago' | 'none';
      change?: 'with a time' | 'without a time';
      same?: boolean;
      /** Before the case: the channel's own definition put back, which stores a time. */
      stamped?: boolean;
      end: 'written' | 'changed' | 'change_time_missing';
    }) => {
      const id = randomUUID();
      const make = (text: string, time: number | null): Json =>
        withTime({ ...base.channel, id, name: `guard ${id.slice(0, 8)}`, description: text }, time);
      const idle = make('as it was', null);
      const now = await direct('POST', '/channels', idle);
      clock = Math.round((now - Date.now()) / 60_000);
      if (options.time !== 'none') {
        await direct('PUT', `/channels/${id}`, make('as it was', now - 3_600_000 + 123));
      }
      const sent: string[] = [];
      // Armed right before the write under test, so the setup's own reads never set it off.
      let change: typeof options.change;
      const transport: ReadTransport = {
        call: async (spec: RequestSpec) => {
          if (spec.method !== 'GET') {
            sent.push(
              `${spec.method} ${spec.path.replace(id, '{id}')} ${JSON.stringify(spec.query ?? {})}`,
            );
          }
          const answer = await client.request(spec);
          if (spec.method === 'GET' && change !== undefined) {
            const time = change === 'with a time' ? Date.parse(answer.headers?.date ?? '') : null;
            change = undefined;
            await direct('PUT', `/channels/${id}?override=true`, make('theirs', time));
          }
          return answer;
        },
      };
      const read = async () => {
        const got = await runBackup(
          { call: (spec) => client.request(spec) },
          'backup.channel',
          { channel_id: id },
          LIMITS,
        );
        const { channel } = JSON.parse(got.definition) as { channel: Json };
        return { ...got, text: channel.description, time: changeTimeOf(got.definition) };
      };
      const write = (definition: string, revision: number) =>
        options.kind === 'save'
          ? runChannelSave(transport, id, definition, LIMITS, revision)
          : runDefinitionUpdate(transport, { kind: 'channel', id }, definition, LIMITS, revision);
      if (options.stamped) {
        const own = await read();
        expect(own.time).toBeNull();
        expect(await write(own.definition, own.revision ?? -1)).toMatchObject({ updated: true });
        expect(await read()).toMatchObject({ revision: own.revision, text: 'as it was' });
        sent.length = 0;
        // Past the second of that write: else a change is found by the read, and nothing is sent.
        await new Promise((resolve) => setTimeout(resolve, 2500));
      }
      const before = await read();
      if (options.time === 'none' && !options.stamped) expect(before.time).toBeNull();
      else expect(before.time).not.toBeNull();
      const edited = JSON.parse(before.definition) as { channel: Json };
      if (!options.same) edited.channel.description = 'put back';
      change = options.change;
      const answer = await write(JSON.stringify(edited), before.revision ?? -1);
      const after = await read();
      const end = answer.updated ? 'written' : (answer.notTaken ?? 'changed');
      rows.push(
        `| ${options.kind} | ${options.stamped ? 'none, then its own definition put back' : options.time} ` +
          `| ${options.change ?? 'no'} | ${sent.join('; ')} | ${end} ` +
          `| ${before.revision} ${String(before.text)} | ${after.revision} ${String(after.text)} |`,
      );
      expect(end, rows.at(-1)).toBe(options.end);
      expect(after.text).toBe(
        options.change !== undefined
          ? 'theirs'
          : end === 'written' && !options.same
            ? 'put back'
            : 'as it was',
      );
      expect(sent).toHaveLength(1);
      await direct('DELETE', `/channels/${id}`);
    };
    for (const kind of ['update', 'save'] as const) {
      await run({ kind, time: 'an hour ago', end: 'written' });
      await run({ kind, time: 'an hour ago', change: 'with a time', end: 'changed' });
      await run({ kind, time: 'none', end: 'change_time_missing' });
      await run({ kind, time: 'none', change: 'with a time', end: 'change_time_missing' });
      await run({ kind, time: 'none', change: 'without a time', end: 'change_time_missing' });
      await run({ kind, time: 'none', same: true, end: 'written' });
      await run({ kind, time: 'none', stamped: true, end: 'written' });
      await run({ kind, time: 'none', stamped: true, change: 'with a time', end: 'changed' });
    }
    process.stdout.write(
      `\n${name}, engine clock ${clock} min from this one\n` +
        '| call | stored time | change after the read | sent | end | before | after |\n' +
        `|---|---|---|---|---|---|---|\n${rows.join('\n')}\n`,
    );
  });
});
