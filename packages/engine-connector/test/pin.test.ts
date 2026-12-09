import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  AllowList,
  MirthClient,
  PinMismatchError,
  connectPinned,
  normalizeFingerprint,
} from '../src';
import { FakeMirth } from './helpers/fake-mirth';
import { makeSelfSignedCertificate } from './helpers/self-signed';

describe('certificate pinning', () => {
  let fake: FakeMirth;
  let otherFingerprint: string;

  beforeAll(async () => {
    fake = await FakeMirth.start();
    otherFingerprint = makeSelfSignedCertificate('someone-else').fingerprint;
  });
  afterAll(() => fake.close());

  const port = (): number => Number(new URL(fake.url).port);

  it('refuses a certificate that is not the pinned one, with no request sent', async () => {
    const client = new MirthClient({
      target: fake.url,
      fingerprint: otherFingerprint,
      allowList: new AllowList('a'),
    });
    await expect(client.login(fake.user, fake.password)).rejects.toBeInstanceOf(PinMismatchError);
    // Give the server a moment to report anything it might have received.
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(fake.requests).toHaveLength(0);
    expect(fake.bytesReceived).toBe(0);
  });

  it('names both fingerprints in the refusal and nothing else', async () => {
    const error = await connectPinned({
      host: '127.0.0.1',
      port: port(),
      fingerprint: otherFingerprint,
      timeoutMs: 5000,
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(PinMismatchError);
    expect((error as PinMismatchError).expected).toBe(otherFingerprint);
    expect((error as PinMismatchError).actual).toBe(fake.fingerprint);
  });

  it('connects when the fingerprint matches, in any letter case', async () => {
    const socket = await connectPinned({
      host: '127.0.0.1',
      port: port(),
      fingerprint: fake.fingerprint.toLowerCase(),
      timeoutMs: 5000,
    });
    expect(socket.encrypted).toBe(true);
    socket.destroy();
  });

  it('checks the pin again on every request', async () => {
    const before = fake.tlsConnections;
    const client = new MirthClient({
      target: fake.url,
      fingerprint: fake.fingerprint,
      allowList: new AllowList('a'),
    });
    await client.login(fake.user, fake.password);
    await client.request({ method: 'GET', path: '/api/server/id' });
    await client.logout();
    expect(fake.tlsConnections - before).toBe(3);
  });

  it('rejects a fingerprint that is not 32 hex bytes', () => {
    expect(() => normalizeFingerprint('AA:BB')).toThrow(/SHA-256 fingerprint/);
    expect(() => normalizeFingerprint('')).toThrow();
    expect(() => normalizeFingerprint(fake.fingerprint.replaceAll(':', ''))).toThrow();
  });

  it('refuses a target that is not plain https://host[:port]', () => {
    const make = (target: string) =>
      new MirthClient({ target, fingerprint: fake.fingerprint, allowList: new AllowList('a') });
    expect(() => make(`http://127.0.0.1:${port()}`)).toThrow(/https/);
    expect(() => make('https://someone:something@127.0.0.1:8443')).toThrow(/credentials/);
    expect(() => make('https://127.0.0.1:8443/api')).toThrow(/only https/);
  });
});
