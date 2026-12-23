/* eslint-disable no-console, no-undef */
// Records the three files of this folder from one local, throwaway Mirth Connect 4.5.2 container:
// it creates the made-up channels of <inputDir> (channel.json, receivers.json, listener-auth.json), reads each back
// as the backup read does (GET /api/channels/{id}, JSON) and writes the engine's answers.
// See README.md.
//
//   MIRTH_URL=https://127.0.0.1:<port> MIRTH_USER=<user> MIRTH_PASSWORD=<password>
//   pnpm --filter @fivo/api exec tsx <this file> <inputDir> <outDir>
//
// The channel is posted as XML, made by the connector's own JSON-to-XML converter: the engine
// stores a channel posted as JSON as an invalid one.
// <inputDir> may be this folder. Never point this at an engine that is not such a container.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { definitionJsonToXml } from '../../../src/writes/definition-json-xml';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const need = (name) => {
  const value = process.env[name];
  if (value === undefined || value === '') throw new Error(`set ${name}`);
  return value;
};
const url = need('MIRTH_URL');
if (!/^https:\/\/127\.0\.0\.1:\d+$/.test(url)) throw new Error('only https://127.0.0.1:<port>');
const [inputDir, outDir] = process.argv.slice(2);

let cookie = '';
async function call(method, path, type, body) {
  const r = await fetch(`${url}/api${path}`, {
    method,
    headers: {
      'X-Requested-With': 'OpenAPI',
      Accept: 'application/json',
      Cookie: cookie,
      ...(type ? { 'Content-Type': type } : {}),
    },
    body,
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${text.slice(0, 400)}`);
  if (path === '/users/_login') {
    cookie = (r.headers.getSetCookie?.() ?? []).map((c) => c.split(';')[0]).join('; ');
  }
  return text;
}

/** Creates one channel, reads it, and removes it again. */
async function record(channel) {
  const xml = definitionJsonToXml(JSON.stringify({ channel }), 5_000_000, { roots: ['channel'] });
  const made = await call('POST', '/channels', 'application/xml', xml);
  if (!made.includes('true')) throw new Error(`not created: ${made.slice(0, 200)}`);
  const answer = JSON.parse(await call('GET', `/channels/${channel.id}`)).channel;
  await call('DELETE', `/channels/${channel.id}`);
  // As the other recordings: the engine's own times and user ids are not kept.
  delete answer.exportData?.metadata?.lastModified;
  delete answer.exportData?.metadata?.userId;
  if (answer.destinationConnectors === null) throw new Error('the engine stored it as invalid');
  return answer;
}

await call(
  'POST',
  '/users/_login',
  'application/x-www-form-urlencoded',
  new URLSearchParams({
    username: need('MIRTH_USER'),
    password: need('MIRTH_PASSWORD'),
  }).toString(),
);
const TRANSPORTS = {
  TcpReceiverProperties: 'TCP Listener',
  DatabaseReceiverProperties: 'Database Reader',
  FileReceiverProperties: 'File Reader',
  WebServiceReceiverProperties: 'Web Service Listener',
  DICOMReceiverProperties: 'DICOM Listener',
  JmsReceiverProperties: 'JMS Listener',
  JavaScriptReceiverProperties: 'JavaScript Reader',
  VmReceiverProperties: 'Channel Reader',
};
const read = (file) => JSON.parse(readFileSync(join(inputDir, file), 'utf8'));
const { channel } = read('channel.json');
const recorded = await record(channel);

const receivers = {};
let n = 0;
for (const [cls, properties] of Object.entries(read('receivers.json'))) {
  n += 1;
  const answer = await record({
    ...channel,
    id: `11111111-2222-4333-8444-${String(n).padStart(12, '0')}`,
    name: `Fake receiver ${n}`,
    sourceConnector: {
      ...channel.sourceConnector,
      transportName: TRANSPORTS[cls.split('.').at(-1)],
      properties,
    },
  });
  receivers[cls] = answer.sourceConnector.properties;
}

/**
 * An authentication entry the engine could not read into its own class is kept by the engine
 * as the text it was given and answered back unchanged (README.md, "credentialsMap"). An entry
 * it did read is answered from the Java model: `authType`, the field of the parent class, comes
 * first, whatever order was planted. Anything else is refused here.
 */
function readByTheEngine(pluginProperties, where) {
  for (const [cls, entry] of Object.entries(pluginProperties ?? {})) {
    if (!cls.includes('.httpauth.')) continue;
    const first = Object.keys(entry).filter((key) => !key.startsWith('@'))[0];
    if (first !== 'authType') throw new Error(`${where}: the engine did not read ${cls}`);
  }
}
readByTheEngine(recorded.sourceConnector.properties.pluginProperties, 'channel.json');
for (const [cls, properties] of Object.entries(receivers)) {
  readByTheEngine(properties.pluginProperties, cls);
}

// The HTTP Listener once with each authentication type (None, Basic, Digest, JavaScript,
// Custom Java Class, OAuth 2.0 Token Verification): its `pluginProperties`, by type.
const listenerAuth = {};
for (const [type, pluginProperties] of Object.entries(read('listener-auth.json'))) {
  n += 1;
  const answer = await record({
    ...channel,
    id: `11111111-2222-4333-8444-${String(n).padStart(12, '0')}`,
    name: `Fake listener ${n}`,
    sourceConnector: {
      ...channel.sourceConnector,
      properties: { ...channel.sourceConnector.properties, pluginProperties },
    },
  });
  readByTheEngine(answer.sourceConnector.properties.pluginProperties, type);
  listenerAuth[type] = answer.sourceConnector.properties.pluginProperties;
}

mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'channel.json'), `${JSON.stringify({ channel: recorded }, null, 1)}\n`);
writeFileSync(join(outDir, 'receivers.json'), `${JSON.stringify(receivers, null, 1)}\n`);
writeFileSync(
  join(outDir, 'listener-auth.json'),
  `${JSON.stringify(listenerAuth, null, 1)}\n`,
);
console.log(
  'recorded',
  recorded.destinationConnectors.connector.length,
  'destinations,',
  Object.keys(receivers).length + 1,
  'sources,',
  Object.keys(listenerAuth).length,
  'authentication types',
);
