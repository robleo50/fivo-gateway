/**
 * M20 (XML definition writes): the proof against real engines. Skipped unless it is pointed at
 * two local, throwaway Mirth Connect 4.5.2 containers, one with the default charset and one
 * started with `VMOPTIONS=-Dfile.encoding=windows-1252`:
 *
 *   MIRTH_UTF8_URL=https://127.0.0.1:<port> MIRTH_CP1252_URL=https://127.0.0.1:<port>
 *   MIRTH_USER=<user> MIRTH_PASSWORD=<password> [XML_WRITES_REPORT=<file>]
 *   pnpm --filter @fivo/engine-connector exec vitest run test/definition-write.live.test.ts
 *
 * Never point this at an engine that is not such a container: it creates and changes channels,
 * a code template, the global scripts and the configuration map. It refuses any address but
 * `https://127.0.0.1:<port>`. Every text is made up.
 *
 * "Before" is the JSON body the gateway sent until this change, sent here with a plain request
 * (the allow-list refuses it now). "After" is the gateway's own code through the real client
 * and the runtime allow-list.
 */
import { randomUUID } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  MirthClient,
  RuntimeAllowList,
  configurationMapBody,
  configurationMapSha256,
  configurationMapViewSha256,
  definitionJsonToXml,
  definitionXmlToJson,
  globalScriptsBody,
  globalScriptsSha256,
  globalScriptsViewSha256,
  parseConfigurationMap,
  parseGlobalScripts,
  readSettings,
  runBackup,
  runChannelImport,
  runChannelRollback,
  runDefinitionUpdate,
  runSettingsUpdate,
  sendDefinition,
  fetchChannelDefinition,
  storedDiffers,
} from '../src/index';
import type { ReadTransport, ScriptSet } from '../src/index';

const ENGINES = {
  'default charset': process.env.MIRTH_UTF8_URL ?? '',
  'windows-1252': process.env.MIRTH_CP1252_URL ?? '',
};
const live = Object.values(ENGINES).every((url) => /^https:\/\/127\.0\.0\.1:\d+$/.test(url));
const FIXTURES = path.join(import.meta.dirname, 'fixtures', 'definition-xml-4.5.2');
const fixture = (name: string): string =>
  gunzipSync(readFileSync(path.join(FIXTURES, name))).toString('utf8');
const MAX = 3 * 1024 * 1024;
const LIMITS = { maxDefinitionBytes: MAX };
/** A time in the past: Mirth 4.5.2 refuses an update at random when a channel has none. */
const MODIFIED = { time: 1_700_000_000_000, timezone: 'UTC' };

const TEXTS: [string, string][] = [
  ['ASCII', 'plain made-up text'],
  ['U+00E9', 'café made up'],
  ['U+2013', 'a – b'],
  ['U+201C U+201D', '“quoted”'],
  ['U+0141', 'Łódź'],
  ['U+65E5', '日本'],
  ['two emoji', 'ok \u{1F44D} \u{1F34F}'],
  ['tabs', 'a\tb\t\tc'],
  ['CR LF', 'line one\r\nline two\r\n'],
  ['leading and trailing spaces', '  two before, two after  '],
  ['<', 'if (a < b) { }'],
  ['&', 'a && b &amp; c'],
  [']]>', 'x ]]> y'],
  ['empty text', ''],
  ['1 MB script', `// made up\n${'var a = "é–";\n'.repeat(52_000)}`],
];

type Engine = keyof typeof ENGINES;

async function fingerprintOf(url: string): Promise<string> {
  const { port } = new URL(url);
  return await new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: '127.0.0.1',
      port: Number(port),
      rejectUnauthorized: false,
    });
    socket.once('secureConnect', () => {
      const print = socket.getPeerCertificate().fingerprint256;
      socket.destroy();
      resolve(print);
    });
    socket.once('error', reject);
  });
}

/** The gateway's own path: the real client, the pin and the runtime allow-list. */
async function gateway(engine: Engine): Promise<ReadTransport> {
  const client = new MirthClient({
    target: ENGINES[engine],
    fingerprint: await fingerprintOf(ENGINES[engine]),
    allowList: new RuntimeAllowList(),
  });
  await client.login(process.env.MIRTH_USER ?? '', process.env.MIRTH_PASSWORD ?? '');
  return { call: (spec) => client.request(spec) };
}

/** A plain request, for the setup and for the JSON bodies the allow-list refuses now. */
async function plain(engine: Engine): Promise<
  (
    method: string,
    at: string,
    body?: string,
    type?: string,
  ) => Promise<{
    status: number;
    text: string;
  }>
> {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const base = `${ENGINES[engine]}/api`;
  const login = await fetch(`${base}/users/_login`, {
    method: 'POST',
    headers: { 'X-Requested-With': 'OpenAPI', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      username: process.env.MIRTH_USER ?? '',
      password: process.env.MIRTH_PASSWORD ?? '',
    }).toString(),
  });
  const cookie = login.headers
    .getSetCookie()
    .map((c) => c.split(';')[0])
    .join('; ');
  return async (method, at, body, type) => {
    const response = await fetch(`${base}${at}`, {
      method,
      headers: {
        'X-Requested-With': 'OpenAPI',
        Accept: method === 'GET' ? 'application/xml' : 'application/json',
        Cookie: cookie,
        ...(type === undefined ? {} : { 'Content-Type': type }),
      },
      ...(body === undefined ? {} : { body }),
    });
    return { status: response.status, text: await response.text() };
  };
}

type Json = Record<string, unknown>;
const parse = (text: string): Json => JSON.parse(text) as Json;
const read = (xml: string): Json => parse(definitionXmlToJson(xml, 64 * 1024 * 1024));
const textOf = (value: unknown): string =>
  value === null || value === undefined ? '' : String(value);
function verdict(sent: string, stored: string): string {
  if (stored === sent) return 'exact';
  const marks =
    [...stored].filter((c) => c === '?').length - [...sent].filter((c) => c === '?').length;
  if (stored.length === sent.length && marks > 0) return `**damaged** (${marks} as \`?\`)`;
  if (stored === sent.replace(/\r\n/g, '\n')) return '**CR lost**';
  return '**different**';
}

const rows: string[] = [];
/** What `runChannelImport` answers for a definition of another id than the one asked for. */
const importGuard: Record<string, string> = {};

describe.skipIf(!live)('XML definition writes against two local Mirth 4.5.2 containers', () => {
  const baseChannel = (id: string, name: string): Json => {
    const made = parse(fixture('no-destination.json.gz'));
    const channel = made.channel as Json;
    channel.id = id;
    channel.name = name;
    (channel.exportData as Json).metadata = { enabled: true, lastModified: MODIFIED };
    return made;
  };

  for (const engine of Object.keys(ENGINES) as Engine[]) {
    it(`${engine}: before and after, every call and every text`, async () => {
      const call = await gateway(engine);
      const direct = await plain(engine);
      const row = (kind: string, name: string, before: string, after: string): void => {
        rows.push(`| ${engine} | ${kind} | ${name} | ${before} | ${after} |`);
      };
      const channelText = async (id: string, field: string): Promise<string> => {
        const got = await direct('GET', `/channels/${id}`);
        if (got.status !== 200 || got.text.trim() === '') return `(read answered ${got.status})`;
        return textOf((read(got.text).channel as Json)[field]);
      };

      // A code template to update, made once with a plain request.
      const templateId = randomUUID();
      const template = {
        codeTemplate: {
          '@version': '4.5.2',
          id: templateId,
          name: `made-up template ${templateId.slice(0, 8)}`,
          revision: 1,
          lastModified: MODIFIED,
          contextSet: { delegate: { contextType: ['GLOBAL_DEPLOY', 'SOURCE_FILTER_TRANSFORMER'] } },
          properties: {
            '@class': 'com.mirth.connect.model.codetemplates.BasicCodeTemplateProperties',
            type: 'FUNCTION',
            code: 'function madeUp() { return 1; }',
          },
        },
      };
      const made = await direct(
        'PUT',
        `/codeTemplates/${templateId}`,
        definitionJsonToXml(JSON.stringify(template), MAX),
        'application/xml',
      );
      expect(made.status).toBe(200);
      const templateCode = async (): Promise<string> =>
        textOf(
          (
            (read((await direct('GET', `/codeTemplates/${templateId}`)).text).codeTemplate as Json)
              .properties as Json
          ).code,
        );
      const scripts = async (): Promise<ScriptSet> =>
        parseGlobalScripts(read((await direct('GET', '/server/globalScripts')).text));
      const mapOf = async () =>
        parseConfigurationMap(read((await direct('GET', '/server/configurationMap')).text));

      for (const [name, text] of TEXTS) {
        const field = name === '1 MB script' ? 'preprocessingScript' : 'description';

        // Create.
        const oldId = randomUUID();
        const old = baseChannel(oldId, `made-up before ${oldId.slice(0, 8)}`);
        (old.channel as Json)[field] = text;
        const posted = await direct('POST', '/channels', JSON.stringify(old), 'application/json');
        const beforeCreate =
          posted.status === 200
            ? verdict(text, await channelText(oldId, field))
            : `${posted.status}`;
        const newId = randomUUID();
        const next = baseChannel(newId, `made-up after ${newId.slice(0, 8)}`);
        (next.channel as Json)[field] = text;
        // The import's own write and read back. `runChannelImport` itself ends `channel_exists`
        // on Mirth 4.5.2, before and after this change: the engine answers 204 with no body
        // for an id it does not have, and the import's guard wants a 404 (checked below).
        const created = await sendDefinition(
          call,
          { call: 'create-channel' },
          JSON.stringify(next),
          {
            maxBytes: MAX,
          },
        ).then(
          async (answer) => {
            const stored = await fetchChannelDefinition(call, newId, MAX);
            return answer.status === 200 &&
              stored.kind === 'ok' &&
              !storedDiffers('channel', answer.sent, stored.json)
              ? 'ok'
              : `status ${answer.status}, stored differs`;
          },
          (error: unknown) => (error as Error).message,
        );
        if (name === 'ASCII') {
          const absent = randomUUID();
          const guard = await runChannelImport(
            call,
            absent,
            JSON.stringify(baseChannel(absent, `made-up guard ${absent.slice(0, 8)}`)),
          ).catch((error: unknown) => (error as Error).message);
          importGuard[engine] = typeof guard === 'string' ? guard : 'created';
        }
        row(
          'create',
          name,
          beforeCreate,
          `${created}, ${verdict(text, await channelText(newId, field))}`,
        );

        // Update: the same two channels, the text in another place.
        const marker = `changed: ${text}`;
        const edit = async (id: string): Promise<{ json: string; revision: number }> => {
          const backup = await runBackup(call, 'backup.channel', { channel_id: id }, LIMITS);
          const value = parse(backup.definition);
          (value.channel as Json)[field] = marker;
          return { json: JSON.stringify(value), revision: backup.revision ?? -1 };
        };
        const oldEdit = await edit(oldId);
        const put = await direct('PUT', `/channels/${oldId}`, oldEdit.json, 'application/json');
        const beforeUpdate =
          put.status === 200 ? verdict(marker, await channelText(oldId, field)) : `${put.status}`;
        const newEdit = await edit(newId);
        const updated = await runDefinitionUpdate(
          call,
          { kind: 'channel', id: newId },
          newEdit.json,
          LIMITS,
          newEdit.revision,
        ).then(
          (answer) => (answer.updated ? 'ok' : 'not taken'),
          (error: unknown) => (error as Error).message,
        );
        row(
          'update',
          name,
          beforeUpdate,
          `${updated}, ${verdict(marker, await channelText(newId, field))}`,
        );

        // Code template: before with JSON, after through the gateway.
        const templateEdit = async (code: string): Promise<{ json: string; revision: number }> => {
          const backup = await runBackup(
            call,
            'backup.code_template',
            { code_template_id: templateId },
            LIMITS,
          );
          const value = parse(backup.definition);
          ((value.codeTemplate as Json).properties as Json).code = code;
          return { json: JSON.stringify(value), revision: backup.revision ?? -1 };
        };
        // The engine parses a template's code: the text stands in a comment of valid JavaScript.
        const oldCode = `/* before ${text} */\nfunction madeUp() { return 1; }`;
        const oldTemplate = await templateEdit(oldCode);
        const putTemplate = await direct(
          'PUT',
          `/codeTemplates/${templateId}`,
          oldTemplate.json,
          'application/json',
        );
        const beforeTemplate =
          putTemplate.status === 200
            ? verdict(oldCode, await templateCode())
            : `${putTemplate.status}`;
        const newCode = `/* after ${text} */\nfunction madeUp() { return 2; }`;
        const newTemplate = await templateEdit(newCode);
        const templated = await runDefinitionUpdate(
          call,
          { kind: 'code_template', id: templateId },
          newTemplate.json,
          LIMITS,
          newTemplate.revision,
        ).then(
          (answer) => (answer.updated ? 'ok' : 'not taken'),
          (error: unknown) => (error as Error).message,
        );
        row(
          'code template',
          name,
          beforeTemplate,
          `${templated}, ${verdict(newCode, await templateCode())}`,
        );

        // Global scripts.
        const was = await scripts();
        // The engine compiles a global script: the text stands in a comment.
        const oldScripts = { ...was, deploy: `/* before ${text} */\nreturn;` };
        const putScripts = await direct(
          'PUT',
          '/server/globalScripts',
          globalScriptsBody(oldScripts),
          'application/json',
        );
        const beforeScripts =
          putScripts.status < 300
            ? verdict(oldScripts.deploy, (await scripts()).deploy)
            : `${putScripts.status}`;
        const current = parseGlobalScripts(
          parse(await readSettings(call, 'global_scripts', LIMITS)),
        );
        const newScripts = { ...current, deploy: `/* after ${text} */\nreturn;` };
        const scripted = await runSettingsUpdate(
          call,
          { kind: 'global_scripts', scripts: newScripts },
          { sha256: globalScriptsSha256(current), viewSha256: globalScriptsViewSha256(current) },
          LIMITS,
        ).then(
          (answer) => (answer.updated ? 'ok' : 'not taken'),
          (error: unknown) => (error as Error).message,
        );
        row(
          'global scripts',
          name,
          beforeScripts,
          `${scripted}, ${verdict(newScripts.deploy, (await scripts()).deploy)}`,
        );

        // Configuration map: the text as a value and as a comment.
        const entry = { key: 'made.up.key', value: `v ${text}`, comment: `c ${text}` };
        const putMap = await direct(
          'PUT',
          '/server/configurationMap',
          configurationMapBody([entry]),
          'application/json',
        );
        const stored = (await mapOf())[0];
        const beforeMap =
          putMap.status < 300
            ? `${verdict(entry.value, stored?.value ?? '')} / ${verdict(entry.comment, stored?.comment ?? '')}`
            : `${putMap.status}`;
        const currentMap = parseConfigurationMap(
          parse(await readSettings(call, 'configuration_map', LIMITS)),
        );
        const nextEntry = { key: 'made.up.key', value: `w ${text}`, comment: `d ${text}` };
        const mapped = await runSettingsUpdate(
          call,
          { kind: 'configuration_map', entries: [nextEntry] },
          {
            sha256: configurationMapSha256(currentMap),
            viewSha256: configurationMapViewSha256(currentMap),
          },
          LIMITS,
        ).then(
          (answer) => (answer.updated ? 'ok' : 'not taken'),
          (error: unknown) => (error as Error).message,
        );
        const after = (await mapOf())[0];
        row(
          'configuration map',
          name,
          beforeMap,
          `${mapped}, ${verdict(nextEntry.value, after?.value ?? '')} / ${verdict(nextEntry.comment, after?.comment ?? '')}`,
        );
      }
    }, 900_000);

    it(`${engine}: every recorded channel round trips`, async () => {
      const call = await gateway(engine);
      const direct = await plain(engine);
      const names = readdirSync(FIXTURES)
        .filter((file) => file.endsWith('.json.gz'))
        .map((file) => file.replace('.json.gz', ''));
      const failed: string[] = [];
      for (const name of names) {
        // The recorded channel, planted as the engine's own XML with a last modified time.
        const xml = fixture(`${name}.xml.gz`).replace(
          /<metadata>/,
          `<metadata><lastModified><time>${MODIFIED.time}</time><timezone>UTC</timezone></lastModified>`,
        );
        const id = /<id>([0-9a-f-]{36})<\/id>/.exec(xml)?.[1] ?? '';
        const planted = await direct('POST', '/channels', xml, 'application/xml');
        if (planted.status !== 200) {
          failed.push(`${name}: plant ${planted.status}`);
          continue;
        }
        try {
          const first = await runBackup(call, 'backup.channel', { channel_id: id }, LIMITS);
          // A real change, so the engine writes: another description, through the update.
          const changed = parse(first.definition);
          (changed.channel as Json).description = 'made-up change before the round trip';
          const step = await runDefinitionUpdate(
            call,
            { kind: 'channel', id },
            JSON.stringify(changed),
            LIMITS,
            first.revision ?? -1,
          );
          // Read, write it back unchanged, read again.
          const taken = await runChannelRollback(
            call,
            id,
            first.definition,
            LIMITS,
            (first.revision ?? 0) + 1,
          );
          const second = await runBackup(call, 'backup.channel', { channel_id: id }, LIMITS);
          // And from a backup in today's stored form: the engine's recorded JSON text.
          const recorded = fixture(`${name}.json.gz`);
          const again = await runDefinitionUpdate(
            call,
            { kind: 'channel', id },
            JSON.stringify(changed),
            LIMITS,
            second.revision ?? -1,
          );
          const restored = await runChannelRollback(
            call,
            id,
            recorded,
            LIMITS,
            (second.revision ?? 0) + 1,
          );
          const third = await runBackup(call, 'backup.channel', { channel_id: id }, LIMITS);
          const strip = (text: string): string => text.replace(/"revision":\d+/, '"revision":0');
          const ok =
            step.updated &&
            taken.updated &&
            again.updated &&
            restored.updated &&
            second.revision === (first.revision ?? 0) + 2 &&
            strip(second.definition) === strip(first.definition) &&
            !storedDiffers('channel', recorded, third.definition);
          if (!ok) failed.push(name);
        } catch (error) {
          failed.push(`${name}: ${(error as Error).message}`);
        }
      }
      rows.push(
        `| ${engine} | round trip | ${names.length} recorded channels | | ${names.length - failed.length} identical${failed.length === 0 ? '' : `; not: ${failed.join(', ')}`} |`,
      );
      expect(failed).toEqual([]);
    }, 900_000);
  }

  it('writes the report', () => {
    const report = [
      '| Engine | Call | Text | Before (JSON body) | After (XML body) |',
      '| --- | --- | --- | --- | --- |',
      ...rows,
      '',
      `runChannelImport for a channel the engine does not have: ${JSON.stringify(importGuard)}`,
    ].join('\n');
    if (process.env.XML_WRITES_REPORT !== undefined) {
      writeFileSync(process.env.XML_WRITES_REPORT, `${report}\n`);
    }
    expect(
      rows.filter((line) => /\| [^|]*(damaged|different|CR lost|not taken|:)[^|]*\|$/.test(line)),
    ).toEqual([]);
  });
});
