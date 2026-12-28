/**
 * M38 C0b: every connector of the recorded definitions (made-up data, Mirth 4.5.2 and 4.0.1),
 * one per property class, with its transformers; and a planter that puts a value in every
 * property of a connector.
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
export type Json = Record<string, any>;
const FIXTURES = path.resolve(import.meta.dirname, '../fixtures');

const read = (file: string): unknown => {
  const bytes = fs.readFileSync(path.join(FIXTURES, file));
  return JSON.parse((file.endsWith('.gz') ? zlib.gunzipSync(bytes) : bytes).toString('utf8'));
};
const files = [
  ...['4.0.1', '4.5.2'].flatMap((version) => [
    `channel-definition-${version}/channel.json`,
    `channel-definition-${version}/receivers.json`,
  ]),
  ...fs
    .readdirSync(path.join(FIXTURES, 'definition-xml-4.5.2'))
    .filter((name) => /^(?:every|source|three|one-d).*\.json\.gz$/.test(name))
    .map((name) => `definition-xml-4.5.2/${name}`),
];

/** Everything recorded: each connector object, the richest one of its class last. */
export function recordedConnectors(): Json[] {
  const found: Json[] = [];
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(walk);
    else if (typeof value === 'object' && value !== null) {
      const one = value as Json;
      if (typeof one.properties?.['@class'] === 'string' && 'transportName' in one) found.push(one);
      else if (
        /(?:Receiver|Dispatcher)Properties$/.test(String(one['@class'])) &&
        /connectors\./.test(one['@class'])
      )
        found.push({ transportName: 'Made-up', properties: one });
      Object.values(one).forEach(walk);
    }
  };
  for (const file of files) walk(read(file));
  return found;
}

/** One connector per class: the union of the properties of every recorded one. */
export function connectorPerClass(): Map<string, Json> {
  const byClass = new Map<string, Json>();
  const merge = (into: Json, from: Json): Json => {
    const out = { ...into };
    for (const [key, value] of Object.entries(from)) {
      const old = out[key];
      if (typeof old === 'object' && old !== null && typeof value === 'object' && value !== null)
        out[key] = Array.isArray(old) || Array.isArray(value) ? value : merge(old, value as Json);
      else if (old === undefined || old === null) out[key] = value;
    }
    return out;
  };
  for (const connector of recordedConnectors()) {
    const name = connector.properties['@class'] as string;
    byClass.set(name, merge(byClass.get(name) ?? {}, connector));
  }
  return byClass;
}

/** A copy with `plant(path, value)` at every leaf that is not an attribute of the engine. */
export function planted(
  value: unknown,
  plant: (path: string, value: unknown) => unknown,
  at = '',
): unknown {
  if (Array.isArray(value)) return value.map((item) => planted(item, plant, at));
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [
        key,
        key.startsWith('@') ? item : planted(item, plant, at === '' ? key : `${at}.${key}`),
      ]),
    );
  }
  return plant(at, value);
}

export const CHANNEL_ID = '11111111-2222-4333-8444-555555555555';

/** A made-up channel with this connector: a reader as the source, a writer as destination 1. */
export function channelWith(connector: Json): { channel: Json; metaDataId: number } {
  const source = /Receiver/.test(connector.properties?.['@class'] ?? '');
  const reader = {
    metaDataId: 0,
    name: 'sourceConnector',
    transportName: 'Channel Reader',
    properties: { '@class': 'com.mirth.connect.connectors.vm.VmReceiverProperties' },
  };
  const metaDataId = source ? 0 : 1;
  const one = { ...connector, metaDataId, name: connector.name ?? 'Made-up connector' };
  return {
    metaDataId,
    channel: {
      '@version': '4.5.2',
      id: CHANNEL_ID,
      name: 'Made-up channel',
      revision: 3,
      sourceConnector: source ? one : reader,
      destinationConnectors: source ? null : { connector: one },
    },
  };
}
