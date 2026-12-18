/**
 * M13 CC2: the TLS handshake probe. Local test servers only (127.0.0.1): a TLS 1.3 server, a
 * TLS 1.1-only server where this Node build can still speak it, a plain TCP listener, a
 * plain HTTP server, a closed port and a name that does not resolve.
 */
import { createHash } from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { EngineSession } from '@fivo/engine-connector';
import { joinCertificates, joinTlsProbes, tlsCipherAllowed } from '@fivo/protocol';
import type { Payload, TlsProbePass } from '@fivo/protocol';
import { CertificateSync } from '../src/certificates';
import type { Logger } from '../src/log';
import { TlsProbeSync, engineEndpoint, probeEndpoint, targetsOf } from '../src/tls-probe';
import type { ProbeChannel, TlsProbeDeps } from '../src/tls-probe';
import { makeCert } from './helpers/make-cert';
import type { MadeCert } from './helpers/make-cert';

const CH_A = '11111111-2222-4333-8444-555555555555';
const CH_B = '66666666-7777-4888-9999-aaaaaaaaaaaa';
const TIMEOUT = 400;
const log: Logger = {
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
} as never;

interface Counted {
  port: number;
  /** TCP connections accepted. */
  connections: number;
  /** Bytes received as application data (after TLS, on a TLS server). */
  appBytes: number;
  /** Every byte a plain listener received. */
  raw: Buffer[];
  open: number;
  close: () => Promise<void>;
}
/** When each TCP connection was accepted, over every test server. */
let accepts: number[] = [];
const servers: Counted[] = [];

function listen(server: net.Server, counted: Omit<Counted, 'port' | 'close'>): Promise<Counted> {
  return new Promise((resolve) => {
    const sockets = new Set<net.Socket>();
    server.on('connection', (socket) => {
      sockets.add(socket);
      counted.connections++;
      accepts.push(Date.now());
      socket.on('close', () => sockets.delete(socket));
      socket.on('error', () => undefined);
    });
    server.listen(0, '127.0.0.1', () => {
      const made = Object.assign(counted, {
        port: (server.address() as AddressInfo).port,
        close: () =>
          new Promise<void>((done) => {
            for (const socket of sockets) socket.destroy();
            server.close(() => done());
          }),
      });
      servers.push(made);
      resolve(made);
    });
  });
}
const fresh = () => ({ connections: 0, appBytes: 0, raw: [] as Buffer[], open: 0 });

function tlsServer(cert: MadeCert, options: tls.TlsOptions = {}): Promise<Counted> {
  const counted = fresh();
  const server = tls.createServer({ key: cert.keyPem, cert: cert.pem, ...options }, (socket) => {
    socket.on('data', (chunk: Buffer) => (counted.appBytes += chunk.length));
    socket.on('error', () => undefined);
  });
  server.on('tlsClientError', () => undefined);
  return listen(server, counted);
}
/** A plain listener that waits for its own protocol and answers nothing (as MLLP does). */
function plainServer(): Promise<Counted> {
  const counted = fresh();
  const server = net.createServer((socket) => {
    socket.on('data', (chunk: Buffer) => counted.raw.push(chunk));
  });
  return listen(server, counted);
}

let cert: MadeCert;
let tls13: Counted;
let tls11: Counted | undefined;
let plain: Counted;
let plainHttp: Counted;
let closedPort: number;

beforeAll(async () => {
  cert = makeCert({ cn: 'localhost', dns: ['localhost'] });
  tls13 = await tlsServer(cert, { minVersion: 'TLSv1.3' });
  try {
    tls11 = await tlsServer(cert, {
      minVersion: 'TLSv1.1',
      maxVersion: 'TLSv1.1',
      ciphers: 'DEFAULT:@SECLEVEL=0',
    });
  } catch {
    tls11 = undefined;
  }
  plain = await plainServer();
  const web = fresh();
  plainHttp = await listen(
    http.createServer((_request, response) => response.end('ok')),
    web,
  );
  const gone = await plainServer();
  closedPort = gone.port;
  await gone.close();
});
afterAll(async () => {
  await Promise.all(servers.map((server) => server.close()));
});

describe('probeEndpoint', () => {
  it('records a TLS 1.3 handshake: version, cipher, the leaf, the chain and the name', async () => {
    const shake = await probeEndpoint('localhost', tls13.port, TIMEOUT);
    expect(shake.outcome).toBe('ok');
    expect(shake.tls_version).toBe('TLSv1.3');
    expect(shake.cipher).toMatch(/^TLS_(AES|CHACHA20)_/);
    expect(tlsCipherAllowed(shake.cipher as string)).toBe(true);
    expect(shake.leaf?.fingerprint_sha256).toBe(
      createHash('sha256').update(cert.der).digest('hex'),
    );
    expect(shake.leaf?.not_after).toBeGreaterThan(Date.now());
    // Self-signed: not in the Node trust store. The name matches.
    expect(shake.chain_valid).toBe(false);
    expect(shake.hostname_match).toBe(true);
    // By address: no SNI, and the certificate does not name the address.
    const byAddress = await probeEndpoint('127.0.0.1', tls13.port, TIMEOUT);
    expect(byAddress.outcome).toBe('ok');
    expect(byAddress.hostname_match).toBe(false);
  });

  it('records TLS 1.1 as TLS 1.1 where this Node build can speak it, never as a failure of the probe', async () => {
    if (tls11 === undefined) return;
    const shake = await probeEndpoint('localhost', tls11.port, TIMEOUT);
    // A Node build without TLS 1.1 answers handshake_failed: the endpoint speaks TLS, and
    // no version is claimed. With it, the version is recorded.
    expect(['ok', 'handshake_failed']).toContain(shake.outcome);
    if (shake.outcome === 'ok') {
      expect(shake.tls_version).toBe('TLSv1.1');
      expect(shake.leaf).not.toBeNull();
    } else {
      expect(shake.tls_version).toBeNull();
    }
  });

  it('answers no_tls for a plain TCP listener and a plain HTTP server, refused for a closed port, dns for a name that does not resolve', async () => {
    expect((await probeEndpoint('127.0.0.1', plain.port, TIMEOUT)).outcome).toBe('no_tls');
    expect((await probeEndpoint('127.0.0.1', plainHttp.port, TIMEOUT)).outcome).toBe('no_tls');
    expect((await probeEndpoint('127.0.0.1', closedPort, TIMEOUT)).outcome).toBe('refused');
    const unresolved = await probeEndpoint('no-such-host.invalid', 443, 4000);
    expect(unresolved).toEqual({
      outcome: 'dns',
      tls_version: null,
      cipher: null,
      leaf: null,
      chain_valid: null,
      hostname_match: null,
    });
  });

  it('writes no application byte: a TLS server reads none, a plain listener sees one ClientHello and nothing else', async () => {
    const secure = await tlsServer(cert);
    const listener = await plainServer();
    expect((await probeEndpoint('localhost', secure.port, TIMEOUT)).outcome).toBe('ok');
    expect((await probeEndpoint('127.0.0.1', listener.port, TIMEOUT)).outcome).toBe('no_tls');
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(secure.connections).toBe(1);
    expect(secure.appBytes).toBe(0);
    const seen = Buffer.concat(listener.raw);
    // One TLS record of type handshake (22) holding a ClientHello (1), and not a byte more.
    expect(seen[0]).toBe(22);
    expect(seen[5]).toBe(1);
    expect(seen.length).toBe(5 + seen.readUInt16BE(3));
  });
});

const connector = (meta: number, transport: string, more: Record<string, unknown> = {}) => ({
  meta_data_id: meta,
  transport_name: transport,
  enabled: true,
  host: null,
  port: null,
  scheme: null,
  ...more,
});

describe('targetsOf', () => {
  it('takes listeners on the engine host and senders on their own host, and nothing else', () => {
    const channel: ProbeChannel = {
      channel_id: CH_A,
      enabled: true,
      connectors: [
        connector(0, 'TCP Listener', { host: '0.0.0.0', port: 6661 }),
        connector(1, 'HTTP Sender', { host: 'partner.example.test', scheme: 'https' }),
        connector(2, 'Web Service Sender', { host: 'ws.example.test', port: 8443 }),
        connector(3, 'Database Writer', { host: 'db.example.test', port: 5432 }),
        connector(4, 'File Writer', { host: 'files.example.test', port: 22, scheme: 'sftp' }),
        connector(5, 'JavaScript Writer'),
        connector(6, 'Channel Writer'),
        connector(7, 'TCP Sender', { host: '${partnerHost}', port: 6661 }),
        connector(8, 'TCP Sender', { host: 'off.example.test', port: 6661, enabled: false }),
        connector(9, 'SMTP Sender', { host: 'mail.example.test', port: 25 }),
      ],
    };
    expect(targetsOf(channel, 'engine.example.test')).toEqual([
      {
        channel_id: CH_A,
        meta_data_id: 0,
        direction: 'listener',
        host: 'engine.example.test',
        port: 6661,
      },
      {
        channel_id: CH_A,
        meta_data_id: 1,
        direction: 'sender',
        host: 'partner.example.test',
        port: 443,
      },
      {
        channel_id: CH_A,
        meta_data_id: 2,
        direction: 'sender',
        host: 'ws.example.test',
        port: 8443,
      },
    ]);
    expect(targetsOf({ ...channel, enabled: false }, 'engine.example.test')).toEqual([]);
    expect(engineEndpoint('https://engine.example.test:8443')).toEqual({
      host: 'engine.example.test',
      port: 8443,
    });
  });
});

describe('TlsProbeSync', () => {
  function harness(more: Partial<TlsProbeDeps> = {}) {
    const frames: Payload<'tls_probes'>[] = [];
    const state = { partner: false, enabled: true, up: true, now: Date.UTC(2026, 11, 12) };
    const sync = new TlsProbeSync({
      send: (frame) => {
        if (state.up) frames.push(frame);
        return Promise.resolve(state.up);
      },
      now: () => state.now,
      log,
      baseUrl: () => `https://localhost:${tls13.port}`,
      partner: () => state.partner,
      enabled: () => state.enabled,
      timeoutMs: TIMEOUT,
      ...more,
    });
    const passes = (): TlsProbePass[] =>
      frames.map((frame) => joinTlsProbes([frame.data]) as TlsProbePass);
    return { sync, frames, state, passes };
  }

  it('probes own listeners and the admin server; partner senders only while the switch is on; database and file connectors never', async () => {
    const listener = await plainServer();
    const partner = await tlsServer(cert);
    const database = await plainServer();
    const files = await plainServer();
    const channel: ProbeChannel = {
      channel_id: CH_A,
      enabled: true,
      connectors: [
        connector(0, 'TCP Listener', { host: '0.0.0.0', port: listener.port }),
        connector(1, 'HTTP Sender', { host: 'localhost', port: partner.port, scheme: 'https' }),
        connector(2, 'Database Writer', { host: 'localhost', port: database.port }),
        connector(3, 'File Writer', { host: 'localhost', port: files.port, scheme: 'sftp' }),
      ],
    };
    const { sync, state, passes } = harness();
    const keys = new Map([[CH_A, 'rev-1']]);
    const adminBefore = tls13.connections;
    await sync.run('engine-1', keys, [channel]);
    expect(partner.connections).toBe(0);
    expect(listener.connections).toBe(1);
    expect(tls13.connections).toBe(adminBefore + 1);
    const first = passes()[0] as TlsProbePass;
    expect(first).toMatchObject({ complete: true, full: true, partner: false, skipped: 0 });
    expect(first.probes.map((p) => [p.channel_id, p.meta_data_id, p.direction, p.outcome])).toEqual(
      [
        [null, null, 'listener', 'ok'],
        [CH_A, 0, 'listener', 'no_tls'],
      ],
    );
    // The leaf of the admin server is ready for the certificate pass, as `handshake`, own.
    const leaves = sync.handshakeCertificates('engine-1');
    expect(leaves?.state).toBe('ok');
    expect(leaves?.certificates.map((c) => [c.source, c.ownership, c.channel_ids])).toEqual([
      ['handshake', 'own', []],
    ]);

    // The same inventory again: nothing changed, nothing is probed.
    await sync.run('engine-1', keys, [channel]);
    expect(passes()).toHaveLength(1);
    expect(listener.connections).toBe(1);

    // The organization turns partner probing on: a full pass now, with the sender.
    state.partner = true;
    await sync.run('engine-1', keys, []);
    expect(partner.connections).toBe(1);
    expect(partner.appBytes).toBe(0);
    const second = passes()[1] as TlsProbePass;
    expect(second).toMatchObject({ complete: true, full: true, partner: true });
    expect(second.probes.map((p) => [p.meta_data_id, p.direction, p.outcome])).toEqual([
      [null, 'listener', 'ok'],
      [0, 'listener', 'no_tls'],
      [1, 'sender', 'ok'],
    ]);
    expect(
      sync.handshakeCertificates('engine-1')?.certificates.map((c) => [c.ownership, c.channel_ids]),
    ).toEqual([
      ['own', []],
      ['partner', [CH_A]],
    ]);
    // Never, with the switch on or off.
    expect(database.connections).toBe(0);
    expect(files.connections).toBe(0);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(Buffer.concat(database.raw).length + Buffer.concat(files.raw).length).toBe(0);
  });

  it('probes only the channel whose revision changed, and a full pass again after a day', async () => {
    const a = await plainServer();
    const b = await plainServer();
    const channelA: ProbeChannel = {
      channel_id: CH_A,
      enabled: true,
      connectors: [connector(0, 'HTTP Listener', { port: a.port })],
    };
    const channelB: ProbeChannel = {
      channel_id: CH_B,
      enabled: true,
      connectors: [connector(0, 'Web Service Listener', { port: b.port })],
    };
    const { sync, state, passes } = harness();
    await sync.run(
      'engine-1',
      new Map([
        [CH_A, 'a1'],
        [CH_B, 'b1'],
      ]),
      [channelA, channelB],
    );
    expect([a.connections, b.connections]).toEqual([1, 1]);
    // The link came back and every definition was read again: same revisions, no probe.
    await sync.run(
      'engine-1',
      new Map([
        [CH_A, 'a1'],
        [CH_B, 'b1'],
      ]),
      [channelA, channelB],
    );
    expect([a.connections, b.connections]).toEqual([1, 1]);
    await sync.run(
      'engine-1',
      new Map([
        [CH_A, 'a1'],
        [CH_B, 'b2'],
      ]),
      [channelB],
    );
    expect([a.connections, b.connections]).toEqual([1, 2]);
    const partial = passes()[1] as TlsProbePass;
    expect(partial).toMatchObject({ complete: true, full: false });
    expect(partial.probes.map((p) => p.channel_id)).toEqual([CH_B]);
    state.now += 36 * 60 * 60 * 1000;
    await sync.run(
      'engine-1',
      new Map([
        [CH_A, 'a1'],
        [CH_B, 'b2'],
      ]),
      [],
    );
    expect([a.connections, b.connections]).toEqual([2, 3]);
    expect(passes()[2]).toMatchObject({ complete: true, full: true });
  });

  it('makes at most 4 handshakes at once, sends a pass the link refused again without probing again, and does nothing while switched off', async () => {
    const listeners = await Promise.all(Array.from({ length: 12 }, () => plainServer()));
    const channel: ProbeChannel = {
      channel_id: CH_A,
      enabled: true,
      connectors: listeners.map((l, i) => connector(i, 'TCP Listener', { port: l.port })),
    };
    const keys = new Map([[CH_A, 'rev-1']]);
    const { sync, state, passes } = harness({ baseUrl: () => `https://127.0.0.1:${closedPort}` });
    state.enabled = false;
    await sync.run('engine-1', keys, [channel]);
    expect(listeners.reduce((sum, l) => sum + l.connections, 0)).toBe(0);
    expect(sync.handshakeCertificates('engine-1')).toBeUndefined();

    state.enabled = true;
    state.up = false;
    accepts = [];
    const started = Date.now();
    await sync.run('engine-1', keys, []);
    // Every listener holds its connection until the probe's timeout, so the handshakes
    // come in waves a timeout apart: never more than 4 in one wave, and three waves.
    const waves = accepts.map(
      (at) => accepts.filter((b) => b >= at && b < at + TIMEOUT / 2).length,
    );
    expect(Math.max(...waves)).toBe(4);
    expect(Date.now() - started).toBeGreaterThanOrEqual(3 * TIMEOUT - 50);
    expect(listeners.map((l) => l.connections)).toEqual(listeners.map(() => 1));
    expect(passes()).toHaveLength(0);
    // The link is back: the same pass goes out, and no listener sees a second handshake.
    state.up = true;
    await sync.run('engine-1', keys, []);
    expect(passes()).toHaveLength(1);
    expect((passes()[0] as TlsProbePass).probes).toHaveLength(13);
    expect((passes()[0] as TlsProbePass).probes[0]).toMatchObject({
      channel_id: null,
      outcome: 'refused',
    });
    expect(listeners.map((l) => l.connections)).toEqual(listeners.map(() => 1));
  });

  // M14 CC7: `gateway.run_tls_probe`, the watcher's request for a re-run.
  const HOUR = 60 * 60 * 1000;
  const listenerChannel = (
    port: number,
    more: ReturnType<typeof connector>[] = [],
  ): ProbeChannel => ({
    channel_id: CH_A,
    enabled: true,
    connectors: [connector(0, 'TCP Listener', { host: '0.0.0.0', port }), ...more],
  });

  it('M15: after an install or roll back of a certificate the full pass runs at once, outside the hourly limit, and not while the switch is off', async () => {
    const listener = await plainServer();
    const { sync, state, passes } = harness();
    // Before the first inventory pass there is nothing to probe.
    await sync.afterRenewal('engine-1');
    expect(passes()).toHaveLength(0);
    await sync.run('engine-1', new Map([[CH_A, 'rev-1']]), [listenerChannel(listener.port)]);
    expect(listener.connections).toBe(1);

    // Ten minutes after a full pass a request from the hub is refused; this one runs.
    state.now += 10 * 60 * 1000;
    expect(sync.requestFull(['engine-1']).skipped).toEqual([
      { engine_id: 'engine-1', code: 'rate_limited' },
    ]);
    await sync.afterRenewal('engine-1');
    expect(listener.connections).toBe(2);
    expect(passes()).toHaveLength(2);
    expect(passes()[1]).toMatchObject({ full: true, complete: true });
    // Twice in a row (an install, then its roll back): each one runs.
    await sync.afterRenewal('engine-1');
    expect(listener.connections).toBe(3);

    // The tlsProbe switch off: no handshake at all.
    state.enabled = false;
    await sync.afterRenewal('engine-1');
    expect(listener.connections).toBe(3);
    expect(passes()).toHaveLength(3);
  });

  it('runs the full pass again on request, at most once an hour per engine, and does not double the daily pass', async () => {
    const listener = await plainServer();
    const { sync, state, passes } = harness();
    const keys = new Map([[CH_A, 'rev-1']]);
    await sync.run('engine-1', keys, [listenerChannel(listener.port)]);
    expect(listener.connections).toBe(1);

    // Within the hour of the first full pass: nothing is probed.
    state.now += 10 * 60 * 1000;
    expect(sync.requestFull(['engine-1'])).toEqual({
      accepted: [],
      skipped: [{ engine_id: 'engine-1', code: 'rate_limited' }],
    });
    await sync.idle('engine-1');
    expect(listener.connections).toBe(1);

    // Two hours on: accepted, and the same full pass runs over the same targets.
    state.now += 2 * HOUR;
    expect(sync.requestFull(['engine-1'])).toEqual({ accepted: ['engine-1'], skipped: [] });
    await sync.idle('engine-1');
    expect(listener.connections).toBe(2);
    expect(passes()).toHaveLength(2);
    expect(passes()[1]).toMatchObject({ full: true, complete: true, partner: false });

    // A second request within the hour probes nothing, whatever the hub asks.
    state.now += 30 * 60 * 1000;
    expect(sync.requestFull(['engine-1', 'engine-1']).accepted).toEqual([]);
    await sync.idle('engine-1');
    expect(listener.connections).toBe(2);
    expect(passes()).toHaveLength(2);

    // The daily slot moved on with the requested pass: the day's pass is not made twice.
    state.now += 3 * HOUR;
    await sync.run('engine-1', keys, []);
    expect(listener.connections).toBe(2);
    expect(passes()).toHaveLength(2);
  });

  it('answers not_ready after a restart and sends nothing, so no stored probe row is marked as gone', async () => {
    const { sync, frames, state } = harness();
    const before = tls13.connections;
    // No inventory pass since the start: the targets are not in memory.
    expect(sync.requestFull(['engine-1'])).toEqual({
      accepted: [],
      skipped: [{ engine_id: 'engine-1', code: 'not_ready' }],
    });
    await sync.idle('engine-1');
    expect(frames).toHaveLength(0);
    expect(tls13.connections).toBe(before);

    // The gateway's own switch off: probe_off, and still nothing.
    state.enabled = false;
    await sync.run('engine-1', new Map([[CH_A, 'rev-1']]), []);
    expect(sync.requestFull(['engine-1'])).toEqual({
      accepted: [],
      skipped: [{ engine_id: 'engine-1', code: 'probe_off' }],
    });
    await sync.idle('engine-1');
    expect(frames).toHaveLength(0);
    expect(tls13.connections).toBe(before);
  });

  it('never probes a partner endpoint on a requested pass while the switch is off', async () => {
    const listener = await plainServer();
    const partner = await tlsServer(cert);
    const channel = listenerChannel(listener.port, [
      connector(1, 'HTTP Sender', { host: 'localhost', port: partner.port, scheme: 'https' }),
    ]);
    const { sync, state, passes } = harness();
    await sync.run('engine-1', new Map([[CH_A, 'rev-1']]), [channel]);
    state.now += 2 * HOUR;
    expect(sync.requestFull(['engine-1']).accepted).toEqual(['engine-1']);
    await sync.idle('engine-1');
    expect(passes()).toHaveLength(2);
    expect(passes()[1]).toMatchObject({ full: true, partner: false });
    expect(passes()[1]?.probes.map((p) => p.direction)).toEqual(['listener', 'listener']);
    expect(partner.connections).toBe(0);
  });

  it('waits its turn behind a running pass and is dropped when that pass was a full one', async () => {
    // A plain listener answers nothing, so a pass over it lasts the handshake timeout.
    const listener = await plainServer();
    const { sync, state, passes } = harness();
    const channel = listenerChannel(listener.port);
    await sync.run('engine-1', new Map([[CH_A, 'rev-1']]), [channel]);
    expect(listener.connections).toBe(1);

    // A partial pass (one changed channel) is running when the request arrives.
    state.now += 2 * HOUR;
    const partial = sync.run('engine-1', new Map([[CH_A, 'rev-2']]), [channel]);
    await new Promise((resolve) => setTimeout(resolve, TIMEOUT / 4));
    expect(listener.connections).toBe(2);
    expect(sync.requestFull(['engine-1']).accepted).toEqual(['engine-1']);
    // Not at once: the requested pass has not started while the partial one runs.
    await new Promise((resolve) => setTimeout(resolve, TIMEOUT / 4));
    expect(listener.connections).toBe(2);
    await partial;
    await sync.idle('engine-1');
    expect(listener.connections).toBe(3);
    expect(passes().map((pass) => pass.full)).toEqual([true, false, true]);

    // The daily full pass is running when a request arrives: the request is accepted, and
    // dropped when its turn comes, because that pass made the handshakes.
    state.now += 25 * HOUR;
    const daily = sync.run('engine-1', new Map([[CH_A, 'rev-2']]), []);
    await new Promise((resolve) => setTimeout(resolve, TIMEOUT / 4));
    expect(sync.requestFull(['engine-1']).accepted).toEqual(['engine-1']);
    await daily;
    await sync.idle('engine-1');
    expect(listener.connections).toBe(4);
    expect(passes().map((pass) => pass.full)).toEqual([true, false, true, true]);
  });

  it('hands the leaf certificate to the certificates frame with source handshake', async () => {
    const { sync } = harness();
    await sync.run('engine-1', new Map(), []);
    const sent: Payload<'certificates'>[] = [];
    const certificates = new CertificateSync({
      send: (frame) => {
        sent.push(frame);
        return Promise.resolve(true);
      },
      now: () => Date.now(),
      log,
      handshake: (id) => sync.handshakeCertificates(id),
    });
    // No engine session to read a plugin from: the plugin read fails, the leaf still goes.
    await certificates.run('engine-1', {} as EngineSession, []);
    const pass = joinCertificates(sent.map((frame) => frame.data));
    expect(pass?.handshake).toBe('ok');
    expect(pass?.certificates).toEqual([
      expect.objectContaining({
        source: 'handshake',
        ownership: 'own',
        alias: `localhost:${tls13.port}`,
        fingerprint_sha256: createHash('sha256').update(cert.der).digest('hex'),
        has_private_key: false,
        channel_ids: [],
      }),
    ]);
    // Metadata only: no PEM body and no key in what is sent.
    expect(JSON.stringify(sent)).not.toMatch(/BEGIN|PRIVATE/);
  });
});
