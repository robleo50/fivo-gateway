/**
 * M32 R1: a fake engine with (or without) the Fivo plugin, made from the contract in
 * openspec/changes/engine-plugin-watch/design.md alone: the five calls, the record chain on
 * the exact text of each line, and the rule set check. Every request passes the real
 * gateway allow-list first. Made-up data only.
 */
import { createHash, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { RuntimeAllowList } from '@fivo/engine-connector';
import type { RequestSpec } from '@fivo/engine-connector';

const sha = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');
const b64url = (text: string): Buffer => Buffer.from(text, 'base64url');

export const SERVER_ID = '0e000000-0000-4000-8000-00000000e001';
export const CHANNEL_A = '0c000000-0000-4000-8000-00000000c00a';
export const CHANNEL_B = '0c000000-0000-4000-8000-00000000c00b';

export interface Hop {
  source_channel_id: string | null;
  source_message_id: number | null;
  target_channel_id: string;
  target_message_id: number;
  at: number;
  kind: string;
}

export class FakePluginEngine {
  /** False: the engine's plugin list has no Fivo plugin and its paths answer 404. */
  installed = true;
  chainId = 'chain-A';
  guard = 'watch';
  lineage = 'on';
  lost = 0;
  startedAt = 1_800_000_000_000;
  first = 1;
  rules: { version: number; received_at: number } | null = null;
  /** The public half of the key rules are signed with; without it no rules are taken. */
  publicKey: KeyObject | undefined;
  records: { line: string; hash: string }[] = [];
  hops: Hop[] = [];
  /** Every request, as `METHOD path?query`. */
  calls: string[] = [];
  /** Fails the calls whose path ends with one of these (HTTP 500). */
  failing: string[] = [];
  /** Extra fields of the status answer (a field the contract does not name). */
  statusExtra: Record<string, unknown> = {};
  rulesBodies: string[] = [];
  readonly #allow = new RuntimeAllowList();

  genesis(): string {
    return sha(`fivo.record.v1\n${this.chainId}`);
  }

  lastHash(): string {
    return this.records[this.records.length - 1]?.hash ?? this.genesis();
  }

  /** Appends one record with the next number; `fields` come after `n`, `t`, `k`. */
  add(k: string, fields: Record<string, unknown> = {}): number {
    const n = this.first + this.records.length;
    return this.addLine(JSON.stringify({ n, t: this.startedAt + n, k, ...fields }));
  }

  /** Appends a line as it is, chained to the one before. */
  addLine(line: string): number {
    this.records.push({ line, hash: sha(`${this.lastHash()}\n${line}`) });
    return this.first + this.records.length - 1;
  }

  save(channel = CHANNEL_A, revision = 1): number {
    return this.add('save', {
      user: 2,
      system: false,
      channel,
      revision,
      new: false,
      hits: [{ code: 'outside_no_tls', connector: 1 }],
    });
  }

  /** The newest number: `lastNumber` when a test took records out or put one in twice. */
  lastNumber: number | undefined;
  last(): number {
    return this.lastNumber ?? this.first + this.records.length - 1;
  }

  /** Calls to the plugin's own paths. */
  pluginCalls(): string[] {
    return this.calls.filter((call) => call.includes('/api/extensions/fivo/'));
  }

  call = (spec: RequestSpec): Promise<{ status: number; body: string }> => {
    // The gate first, as the real session: a request off the list never leaves.
    this.#allow.check(spec);
    const query = new URLSearchParams(spec.query ?? {}).toString();
    this.calls.push(`${spec.method} ${spec.path}${query === '' ? '' : `?${query}`}`);
    const json = (body: unknown, status = 200) =>
      Promise.resolve({ status, body: JSON.stringify(body) });
    if (this.failing.some((end) => spec.path.endsWith(end))) return json({}, 500);
    if (spec.path === '/api/extensions/plugins') {
      const entry = (name: string, path: string) => ({
        string: name,
        'com.mirth.connect.model.PluginMetaData': { name, path, pluginVersion: '1.0.0' },
      });
      return json({
        map: {
          entry: [
            entry('Data Pruner', 'datapruner'),
            ...(this.installed ? [entry('Fivo', 'fivo')] : []),
          ],
        },
      });
    }
    if (!spec.path.startsWith('/api/extensions/fivo/') || !this.installed) return json({}, 404);
    const q = spec.query ?? {};
    switch (spec.path.slice('/api/extensions/fivo'.length)) {
      case '/status':
        return json({
          format: 1,
          plugin_version: '1.0.0',
          engine_version: '4.5.2',
          server_id: SERVER_ID,
          guard: this.guard,
          lineage: this.lineage,
          rules: this.rules,
          record: {
            chain_id: this.chainId,
            first: this.first,
            last: this.last(),
            last_hash: this.lastHash(),
            lost: this.lost,
          },
          started_at: this.startedAt,
          ...this.statusExtra,
        });
      case '/records': {
        // In the order they are held; a line that names no number counts by its place.
        const after = Number(q.after);
        const numbered = this.records.map((record, index) => {
          let n: unknown;
          try {
            n = (JSON.parse(record.line) as { n?: unknown }).n;
          } catch {
            n = undefined;
          }
          return { record, n: typeof n === 'number' ? n : this.first + index };
        });
        return json({
          chain_id: this.chainId,
          records: numbered
            .filter((one) => one.n > after)
            .slice(0, Number(q.limit))
            .map((one) => one.record),
          last: this.last(),
          last_hash: this.lastHash(),
        });
      }
      case '/rules':
        return this.#rules(spec.body?.text ?? '');
      case '/lineage/next':
      case '/lineage/previous': {
        const next = spec.path.endsWith('/next');
        const found = this.hops.filter((hop) =>
          next
            ? hop.source_channel_id === q.channel_id &&
              hop.source_message_id === Number(q.message_id)
            : hop.target_channel_id === q.channel_id &&
              hop.target_message_id === Number(q.message_id),
        );
        const limit = Number(q.limit);
        return json({ hops: found.slice(0, limit), complete: found.length <= limit });
      }
      default:
        return json({}, 404);
    }
  };

  /** `POST /rules` as the contract says the plugin checks it; every answer leaves a record. */
  #rules(body: string): Promise<{ status: number; body: string }> {
    this.rulesBodies.push(body);
    const refuse = (reason: string, version = 0) => {
      this.add('rules', { version, accepted: false, reason });
      return Promise.resolve({ status: 400, body: JSON.stringify({ accepted: false, reason }) });
    };
    const { text, sig } = JSON.parse(body) as { text: string; sig: string };
    if (this.publicKey === undefined) return refuse('no_key');
    if (Buffer.byteLength(text, 'utf8') > 2 * 1024 * 1024) return refuse('too_large');
    if (!verify(null, Buffer.from(`fivo.rules.v1\n${text}`, 'utf8'), this.publicKey, b64url(sig))) {
      return refuse('bad_signature');
    }
    const set = JSON.parse(text) as Record<string, unknown>;
    const version = Number(set.version);
    if (set.format !== 1) return refuse('bad_format', version);
    if (set.server_id !== SERVER_ID) return refuse('wrong_server', version);
    if (set.mode !== 'watch') return refuse('bad_mode', version);
    if (version <= (this.rules?.version ?? 0)) return refuse('old_version', version);
    this.rules = { version, received_at: this.startedAt + 5 };
    this.add('rules', { version, accepted: true, reason: null });
    return Promise.resolve({ status: 200, body: JSON.stringify({ accepted: true, version }) });
  }
}
