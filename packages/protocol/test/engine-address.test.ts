import { describe, expect, it } from 'vitest';
import { sameEngineAddress } from '../src/index';

describe('M23: sameEngineAddress', () => {
  it.each([
    ['https://engine.example:8443', 'https://engine.example:8443'],
    ['https://engine.example:8443', 'https://ENGINE.Example:8443'],
    ['https://engine.example:8443', 'HTTPS://engine.example:8443'],
    ['https://engine.example:8443', 'https://engine.example:8443/'],
    ['https://engine.example:8443', 'https://engine.example.:8443'],
    ['https://engine.example:8443', 'https://engine.example:08443'],
    ['https://engine.example', 'https://engine.example:443'],
    ['https://engine.example:0443', 'https://engine.example.'],
    ['http://engine.example', 'http://engine.example:80'],
    ['https://192.0.2.10:8443', 'https://192.0.2.10:8443/'],
    ['https://[2001:db8::1]:8443', 'https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:8443'],
    ['https://[2001:db8::1]:8443', 'https://[2001:DB8:0:0::1]:8443'],
    ['https://[::1]', 'https://[0:0:0:0:0:0:0:1]:443'],
  ])('the same address: %s and %s', (a, b) => {
    expect(sameEngineAddress(a, b)).toBe(true);
    expect(sameEngineAddress(b, a)).toBe(true);
  });

  it.each([
    // Another port, host or scheme.
    ['https://engine.example:8443', 'https://engine.example:8444'],
    ['https://engine.example:8443', 'https://engine.example'],
    ['https://engine.example:8443', 'https://engine2.example:8443'],
    ['https://engine.example:8443', 'https://engine.example.evil.example:8443'],
    ['https://engine.example:8443', 'https://xengine.example:8443'],
    ['https://engine.example:8443', 'http://engine.example:8443'],
    ['https://engine.example', 'http://engine.example:443'],
    ['https://192.0.2.10:8443', 'https://192.0.2.11:8443'],
    ['https://[2001:db8::1]:8443', 'https://[2001:db8::2]:8443'],
    ['https://[::ffff:192.0.2.10]:8443', 'https://192.0.2.10:8443'],
    // Look-alike hosts: a Cyrillic "е" and "а", a full stop that is not one, a digit for a letter.
    ['https://engine.example:8443', 'https://\u0435ngine.example:8443'],
    ['https://engine.example:8443', 'https://engine.ex\u0430mple:8443'],
    ['https://engine.example:8443', 'https://engine.examp1e:8443'],
    ['https://engine.example:8443', 'https://engine-example:8443'],
    // The host hidden behind a user name, a path, a query or a fragment.
    ['https://engine.example:8443', 'https://engine.example:8443@other.example:8443'],
    ['https://engine.example:8443', 'https://other.example:8443/engine.example:8443'],
    ['https://engine.example:8443', 'https://other.example:8443?engine.example:8443'],
    ['https://engine.example:8443', 'https://other.example:8443#engine.example:8443'],
    ['https://engine.example:8443', 'https://other.example\\@engine.example:8443'],
  ])('different addresses: %s and %s', (a, b) => {
    expect(sameEngineAddress(a, b)).toBe(false);
    expect(sameEngineAddress(b, a)).toBe(false);
  });

  it.each([
    '',
    'engine.example:8443',
    '//engine.example:8443',
    'https:engine.example:8443',
    'https://',
    'https://.',
    'https://:8443',
    'https://engine.example..:8443',
    'https://engine.example:8443/api',
    'https://engine.example:8443//',
    'https://engine.example:8443/?a=1',
    'https://engine.example:8443/#a',
    'https://user@engine.example:8443',
    'https://user:word@engine.example:8443',
    'https://engine.example:99999',
    'https://engine.example:port',
    'https://engine.example:8443 ',
    ' https://engine.example:8443',
    'https://engine\t.example:8443',
    'https://engine.example:8443\n',
    'https://engine.example\\:8443',
    'https://[2001:db8::1%25eth0]:8443',
    'https://[2001:db8::1',
    'ftp://engine.example:8443',
    'wss://engine.example:8443',
    `https://${'a'.repeat(2100)}.example`,
  ])('unreadable, so different from everything and from itself: %j', (text) => {
    expect(sameEngineAddress(text, text)).toBe(false);
    expect(sameEngineAddress(text, 'https://engine.example:8443')).toBe(false);
    expect(sameEngineAddress('https://engine.example:8443', text)).toBe(false);
  });

  it('a value that is not text is different', () => {
    const notText = [undefined, null, 8443, {}, ['https://engine.example:8443']];
    for (const value of notText) {
      expect(sameEngineAddress(value as unknown as string, 'https://engine.example:8443')).toBe(
        false,
      );
      expect(sameEngineAddress('https://engine.example:8443', value as unknown as string)).toBe(
        false,
      );
    }
  });
});
