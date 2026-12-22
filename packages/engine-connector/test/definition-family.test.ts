/**
 * M22: the definition reads and writes (M20, XML) on both engine families. The connector is
 * given no family and must ask for none: Mirth 4.5.2 and OIE 4.7.0 get the same requests, and
 * the same definition gives the same answer. The recorded channels are Mirth 4.5.2's
 * (fixtures/definition-xml-4.5.2); their OIE form here is made up, the same XML with OIE's
 * version in it. Nothing was read from a real OIE for this file.
 */
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  EngineSession,
  RuntimeAllowList,
  definitionJsonToXml,
  definitionXmlToJson,
  engineFamilyFromConnectors,
  runBackup,
  runDefinitionUpdate,
  runRead,
} from '../src/index';
import type { ReadLimits, RequestSpec } from '../src/index';
import { FakeEngine } from './helpers/fake-engine';

const RECORDED = path.join(import.meta.dirname, 'fixtures', 'definition-xml-4.5.2');
const BIG = 64 * 1024 * 1024;
const CHANNEL = '11111111-2222-4333-8444-555555555555';
const PATH = `/api/channels/${CHANNEL}`;
const LIMITS: ReadLimits = {
  maxPage: 100,
  maxItems: 2000,
  maxCodeChars: 65536,
  maxTextChars: 500,
  maxContentChars: 32768,
  maxAnswerBytes: 4 * 1024 * 1024,
  maxDefinitionBytes: 16 * 1024 * 1024,
  maxDefinitionReadBytes: 3 * 1024 * 1024,
};
const ENGINES = [
  { family: 'mirth', version: '4.5.2', url: 'http://www.mirthcorp.com' },
  { family: 'oie', version: '4.7.0', url: 'https://openintegrationengine.org' },
] as const;

/** Made up. The curly quotes are what the engine's JSON form fails on (U+201C, U+201D). */
const SCRIPT = 'var note = “made up”; return message;';
const xmlFor = (version: string, script = SCRIPT): string =>
  `<channel version="${version}">
  <id>${CHANNEL}</id>
  <revision>4</revision>
  <name>Made-up “quoted” feed</name>
  <sourceConnector version="${version}">
    <metaDataId>0</metaDataId>
    <name>sourceConnector</name>
    <properties class="com.mirth.connect.connectors.vm.VmReceiverProperties" version="${version}"/>
    <transportName>Channel Reader</transportName>
    <mode>SOURCE</mode>
    <enabled>true</enabled>
  </sourceConnector>
  <destinationConnectors/>
  <preprocessingScript>${script}</preprocessingScript>
</channel>`;

/** One engine that keeps one channel as XML, behind the real allow-list. */
function engineOf(version: string) {
  const gate = new RuntimeAllowList();
  const state = { xml: xmlFor(version) };
  const requests: string[] = [];
  return {
    state,
    requests,
    call: (spec: RequestSpec) => {
      const entry = gate.check(spec);
      requests.push(`${spec.method} ${spec.path} ${entry.accept} ${spec.body?.kind ?? 'none'}`);
      if (spec.path === '/api/server/version')
        return Promise.resolve({ status: 200, body: version });
      if (spec.path !== PATH) return Promise.resolve({ status: 404, body: '' });
      if (spec.method === 'PUT') {
        state.xml = spec.body?.text ?? '';
        return Promise.resolve({ status: 200, body: '{"boolean":true}' });
      }
      return Promise.resolve({ status: 200, body: state.xml });
    },
  };
}

describe('the recorded channels, as Mirth 4.5.2 and as OIE 4.7.0 (the version changed)', () => {
  const names = readdirSync(RECORDED)
    .filter((file) => file.endsWith('.json.gz'))
    .map((file) => file.replace('.json.gz', ''));
  const gz = (name: string): string =>
    gunzipSync(readFileSync(path.join(RECORDED, name))).toString('utf8');

  it('has all 27 recorded channels', () => {
    expect(names).toHaveLength(27);
  });

  it.each(names)('%s: read and written the same on both', (name) => {
    const mirthXml = gz(`${name}.xml.gz`);
    const mirthJson = gz(`${name}.json.gz`);
    const xml = mirthXml.replaceAll('version="4.5.2"', 'version="4.7.0"');
    const json = mirthJson.replaceAll('"@version":"4.5.2"', '"@version":"4.7.0"');
    expect(xml).not.toBe(mirthXml);
    expect(definitionXmlToJson(mirthXml, BIG)).toBe(mirthJson);
    expect(definitionXmlToJson(xml, BIG)).toBe(json);
    const written = definitionJsonToXml(json, BIG, { roots: ['channel'] });
    expect(definitionXmlToJson(written, BIG)).toBe(json);
  });
});

describe('a channel definition with a curly quote, on both families', () => {
  let engine: FakeEngine | undefined;
  afterEach(async () => {
    await engine?.close();
    engine = undefined;
  });

  it.each(ENGINES)('$family $version: the read over the wire keeps it', async (one) => {
    // This engine is of the family the test says, by the same evidence a discovery reads.
    const connectors = { map: { entry: { string: 'x', connectorMetaData: { url: one.url } } } };
    expect(engineFamilyFromConnectors(JSON.stringify(connectors))).toBe(one.family);

    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up feed' });
    engine.definitionBytes.set(CHANNEL, Buffer.from(xmlFor(one.version), 'utf8'));
    const { url, fingerprint, serverId, user, password } = engine;
    const session = new EngineSession({
      baseUrl: url,
      fingerprint,
      serverId,
      credentials: () => Promise.resolve({ username: user, password }),
    });
    const backup = await runBackup(
      session,
      'backup.channel',
      { channel_id: CHANNEL },
      { maxDefinitionBytes: 3_000_000 },
    );
    expect(engine.definitionAccepts).toEqual(['application/xml']);
    const { channel } = JSON.parse(backup.definition) as { channel: Record<string, unknown> };
    expect(channel).toMatchObject({
      '@version': one.version,
      name: 'Made-up “quoted” feed',
      preprocessingScript: SCRIPT,
      revision: 4,
    });
    expect(await session.channelRevision(CHANNEL, 3_000_000)).toBe(4);
    await session.logout();
  });

  it('read.channel_definition and a write: the same requests and the same result', async () => {
    const seen = [];
    for (const one of ENGINES) {
      const fake = engineOf(one.version);
      const read = await runRead(fake, 'read.channel_definition', { channel_id: CHANNEL }, LIMITS);
      expect(read).toMatchObject({ engineVersion: one.version, revision: 4 });
      expect(read.definition).toContain('Made-up “quoted” feed');

      const next = definitionXmlToJson(xmlFor(one.version, 'return “changed”;'), BIG);
      const wrote = await runDefinitionUpdate(
        fake,
        { kind: 'channel', id: CHANNEL },
        next,
        { maxDefinitionBytes: 3_000_000 },
        4,
      );
      expect(fake.state.xml).toContain('return “changed”;');
      expect(definitionXmlToJson(fake.state.xml, BIG)).toBe(next);
      seen.push({
        requests: fake.requests,
        wrote,
        definition: String(read.definition).replaceAll(one.version, 'VERSION'),
      });
    }
    expect(seen[1]).toEqual(seen[0]);
    expect(seen[0]?.requests).toContain(`PUT ${PATH} application/json channel-xml`);
  });
});
