import { describe, expect, it } from 'vitest';
import type { RequestSpec } from '../src/allowlist';
import type { ReadTransport } from '../src/reads/run';
import { ReadError } from '../src/reads/errors';
import { RuntimeAllowList, RuntimeAllowListError } from '../src/runtime-allowlist';
import {
  parseServerSettingsBackup,
  runServerSettingsBackup,
  runServerSettingsRead,
  runServerSettingsRollback,
  runServerSettingsUpdate,
  SERVER_SETTINGS_ELEMENTS,
  serverSettingsBodyFits,
  ServerSettingsError,
  serverSettingsSha256,
  serverSettingsViewSha256,
  serverSettingsXml,
} from '../src/server-settings';
import type { ServerSettingsState, ServerSettingsValues } from '../src/server-settings';

// M20 U8c, slice 1: the named server settings on the gateway's side. A fake engine behind the
// real allow-list. Every value is made up: plain words, nothing that is a credential.

const PLANTED_PASSWORD = 'planted mail word seven';
const PLANTED_USER = 'planted mail user name';
const PLANTED_HOST = 'planted mail host name';
const LIMITS = { maxAnswerBytes: 1024 * 1024 };

const esc = (text: string): string =>
  text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** What the fake engine does with a PUT. */
type Fault =
  | 'none'
  | 'status_400'
  | 'status_500'
  | 'no_answer'
  | 'question_marks'
  | 'saves_first_field_only'
  | 'moves_mail_password'
  | 'read_back_fails';

class FakeEngine implements ReadTransport {
  readonly fields = new Map<string, string>([
    ['clearGlobalMap', 'true'],
    ['queueBufferSize', '1000'],
    ['smtpTimeout', '5000'],
    ['smtpSecure', 'none'],
    ['smtpAuth', 'true'],
    ['smtpHost', PLANTED_HOST],
    ['smtpUsername', PLANTED_USER],
    ['smtpPassword', PLANTED_PASSWORD],
    ['loginNotificationEnabled', 'false'],
    ['administratorAutoLogoutIntervalEnabled', 'false'],
  ]);
  readonly calls: RequestSpec[] = [];
  /** The exact body of every PUT that reached the engine, as bytes. */
  readonly bodies: Uint8Array[] = [];
  fault: Fault = 'none';
  readonly #gate = new RuntimeAllowList();

  xml(): string {
    const inner = [...this.fields].map(([name, value]) => `<${name}>${esc(value)}</${name}>`);
    // A list with elements inside it, as the engine answers its metadata columns.
    inner.push(
      '<defaultMetaDataColumns><metaDataColumn><name>SOURCE</name></metaDataColumn></defaultMetaDataColumns>',
    );
    return `<serverSettings>\n  ${inner.join('\n  ')}\n</serverSettings>`;
  }

  async call(spec: RequestSpec): Promise<{ status: number; body: string }> {
    // The real gate: what it refuses never reaches the engine.
    const allowed = this.#gate.check(spec);
    this.calls.push(spec);
    if (spec.method === 'GET') {
      expect(allowed.accept).toBe('application/xml');
      if (this.fault === 'read_back_fails' && this.bodies.length > 0) {
        return { status: 503, body: '' };
      }
      return { status: 200, body: this.xml() };
    }
    const text = spec.body?.text ?? '';
    this.bodies.push(new TextEncoder().encode(text));
    if (this.fault === 'status_400') return { status: 400, body: '' };
    if (this.fault === 'status_500') return { status: 500, body: '' };
    if (this.fault === 'no_answer') throw new Error('socket hang up');
    const sent = [...text.matchAll(/<([A-Za-z]+)>([^<]*)<\/\1>/g)].map(
      (found) => [found[1] as string, found[2] as string] as const,
    );
    sent.forEach(([name, value], at) => {
      if (this.fault === 'saves_first_field_only' && at > 0) return;
      const plain = value
        .replace(/&#13;/g, '\r')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&amp;/g, '&');
      this.fields.set(
        name,
        // eslint-disable-next-line no-control-regex
        this.fault === 'question_marks' ? plain.replace(/[^\u0000-\u007F]/g, '?') : plain,
      );
    });
    if (this.fault === 'moves_mail_password') this.fields.set('smtpPassword', 'another word');
    return { status: 204, body: '' };
  }

  puts(): number {
    return this.calls.filter((call) => call.method === 'PUT').length;
  }
}

const expectedOf = async (engine: FakeEngine): Promise<{ sha256: string; viewSha256: string }> => {
  const read = await runServerSettingsRead(engine, LIMITS);
  return {
    sha256: serverSettingsSha256(read.fields as ServerSettingsState),
    viewSha256: read.digest as string,
  };
};

const codeOf = async (run: Promise<unknown>): Promise<ServerSettingsError> => {
  try {
    await run;
  } catch (error) {
    if (error instanceof ServerSettingsError) return error;
    throw error;
  }
  throw new Error('nothing was thrown');
};

describe('read.server_settings (task 1.1)', () => {
  it('answers the six fields, three flags and a digest, and nothing of the mail block', async () => {
    const engine = new FakeEngine();
    engine.fields.set('serverName', 'Büro Nord é');
    const answer = await runServerSettingsRead(engine, LIMITS);
    expect(answer).toEqual({
      fields: {
        environmentName: null,
        serverName: 'Büro Nord é',
        clearGlobalMap: true,
        queueBufferSize: 1000,
        loginNotificationEnabled: false,
        loginNotificationMessage: null,
      },
      smtp_host_set: true,
      smtp_user_set: true,
      smtp_password_set: true,
      digest: expect.stringMatching(/^[0-9a-f]{64}$/),
    });
    const text = JSON.stringify(answer);
    for (const planted of [PLANTED_PASSWORD, PLANTED_USER, PLANTED_HOST]) {
      expect(text).not.toContain(planted);
    }
    // Positive control: a value that is allowed is in the answer.
    expect(text).toContain('Büro Nord é');
    expect(Object.keys(answer.fields as object)).toEqual([...SERVER_SETTINGS_ELEMENTS]);
  });

  it('no digest takes a mail secret in: another password, user name or host gives the same digests', async () => {
    const engine = new FakeEngine();
    const first = await expectedOf(engine);
    engine.fields.set('smtpPassword', 'some other word');
    engine.fields.set('smtpUsername', 'some other user');
    engine.fields.set('smtpHost', 'some other host');
    expect(await expectedOf(engine)).toEqual(first);
    // Positive control: the view digest does move when a flag moves, and with a field.
    engine.fields.delete('smtpPassword');
    const unset = await expectedOf(engine);
    expect(unset.viewSha256).not.toBe(first.viewSha256);
    expect(unset.sha256).toBe(first.sha256);
    engine.fields.set('queueBufferSize', '1001');
    expect((await expectedOf(engine)).sha256).not.toBe(first.sha256);
    const state = (await runServerSettingsRead(engine, LIMITS)).fields as ServerSettingsState;
    expect(
      serverSettingsViewSha256(state, {
        smtp_host_set: true,
        smtp_user_set: true,
        smtp_password_set: false,
      }),
    ).toBe((await expectedOf(engine)).viewSha256);
  });

  it('keeps a name’s exact characters, where the definition converter would make a number or a boolean', async () => {
    const engine = new FakeEngine();
    engine.fields.set('serverName', '007');
    engine.fields.set('environmentName', 'true');
    engine.fields.set('loginNotificationMessage', 'a < b & c\nsecond line');
    const { fields } = await runServerSettingsRead(engine, LIMITS);
    expect(fields).toMatchObject({
      serverName: '007',
      environmentName: 'true',
      loginNotificationMessage: 'a < b & c\nsecond line',
    });
  });

  it('refuses an answer that is not the settings document, with a fixed code', async () => {
    const answers = [
      '<channel><id>x</id></channel>',
      '<!DOCTYPE a [<!ENTITY b "c">]><serverSettings><serverName>&b;</serverName></serverSettings>',
      '<serverSettings><queueBufferSize>many</queueBufferSize></serverSettings>',
      '<serverSettings><serverName>a</serverName><serverName>b</serverName></serverSettings>',
      '<serverSettings><serverName><inner>a</inner></serverName></serverSettings>',
      'not xml',
    ];
    for (const body of answers) {
      const transport: ReadTransport = { call: async () => ({ status: 200, body }) };
      await expect(runServerSettingsRead(transport, LIMITS), body).rejects.toThrow(ReadError);
    }
    const good: ReadTransport = {
      call: async () => ({
        status: 200,
        body: '<serverSettings><serverName>a</serverName></serverSettings>',
      }),
    };
    expect((await runServerSettingsRead(good, LIMITS)).fields).toMatchObject({ serverName: 'a' });
  });

  it('the backup holds the six fields, with which were absent, and no mail field', async () => {
    const engine = new FakeEngine();
    const text = await runServerSettingsBackup(engine, LIMITS);
    expect(JSON.parse(text)).toEqual({
      serverSettings: {
        environmentName: null,
        serverName: null,
        clearGlobalMap: true,
        queueBufferSize: 1000,
        loginNotificationEnabled: false,
        loginNotificationMessage: null,
      },
    });
    expect(text).not.toMatch(/smtp|planted/i);
    expect(parseServerSettingsBackup(text).queueBufferSize).toBe(1000);
    for (const bad of ['{}', '{"serverSettings":{"smtpHost":"x"}}', 'x']) {
      expect(() => parseServerSettingsBackup(bad)).toThrow(ServerSettingsError);
    }
  });
});

describe('the allow-list entry PUT /server/settings (task 1.4)', () => {
  const gate = new RuntimeAllowList();
  const put = (text: string, more: Partial<RequestSpec> = {}): RequestSpec => ({
    method: 'PUT',
    path: '/api/server/settings',
    body: { kind: 'server-settings-xml', text },
    ...more,
  });

  it('takes a body of the six names and refuses every other element, a query and another form', () => {
    const good = serverSettingsXml({ serverName: 'Made-up name', queueBufferSize: 500 });
    expect(gate.check(put(good)).id).toBe('update-server-settings');
    const refused: RequestSpec[] = [
      put('<serverSettings><smtpPassword>word</smtpPassword></serverSettings>'),
      put('<serverSettings><serverName>a</serverName><smtpHost>b</smtpHost></serverSettings>'),
      put('<serverSettings><smtpUsername>word</smtpUsername></serverSettings>'),
      put(
        '<serverSettings><administratorAutoLogoutIntervalEnabled>true</administratorAutoLogoutIntervalEnabled></serverSettings>',
      ),
      put('<serverSettings><notKnown>1</notKnown></serverSettings>'),
      put('<serverSettings><serverName>a</serverName><serverName>b</serverName></serverSettings>'),
      put('<serverSettings><serverName x="1">a</serverName></serverSettings>'),
      put(
        '<serverSettings><serverName><smtpPassword>w</smtpPassword></serverName></serverSettings>',
      ),
      put('<serverSettings><!-- <smtpPassword/> --><serverName>a</serverName></serverSettings>'),
      put('<serverSettings></serverSettings>'),
      put('<serverSettings/>'),
      put(`${good}<smtpPassword>word</smtpPassword>`),
      put(good, { query: { override: 'true' } }),
      put(good, { path: '/api/server/settings/' }),
      { method: 'PUT', path: '/api/server/settings' },
      {
        method: 'PUT',
        path: '/api/server/settings',
        body: { kind: 'configuration-map-xml', text: good },
      },
      {
        method: 'POST',
        path: '/api/server/settings',
        body: { kind: 'server-settings-xml', text: good },
      },
      { method: 'DELETE', path: '/api/server/settings' },
    ];
    for (const request of refused) {
      expect(() => gate.check(request), JSON.stringify(request)).toThrow(RuntimeAllowListError);
    }
    expect(serverSettingsBodyFits(good)).toBe(true);
  });

  it('the XML reader of the path is asked for by name; without it the JSON reader answers as before', () => {
    const path = '/api/server/settings';
    expect(gate.check({ method: 'GET', path, accept: 'application/xml' })).toMatchObject({
      id: 'read-server-settings-xml',
      accept: 'application/xml',
    });
    expect(gate.check({ method: 'GET', path })).toMatchObject({
      id: 'read-server-settings',
      accept: 'application/json',
    });
    // Asking by name opens no other path as XML, and no write.
    expect(() =>
      gate.check({ method: 'GET', path: '/api/users', accept: 'application/xml' }),
    ).toThrow(RuntimeAllowListError);
    expect(() =>
      gate.check({ method: 'POST', path: '/api/users/_logout', accept: 'application/xml' }),
    ).toThrow(RuntimeAllowListError);
    expect(gate.check({ method: 'POST', path: '/api/users/_logout' }).id).toBe('logout');
  });
});

describe('the write (tasks 1.5 and 1.6)', () => {
  /** Every body any test below sent to the fake engine. */
  const allBodies: string[] = [];
  const update = async (
    engine: FakeEngine,
    fields: ServerSettingsValues,
    expected?: { sha256: string; viewSha256: string },
  ) => {
    try {
      return await runServerSettingsUpdate(
        engine,
        fields,
        expected ?? (await expectedOf(engine)),
        LIMITS,
      );
    } finally {
      for (const body of engine.bodies) allBodies.push(new TextDecoder().decode(body));
    }
  };

  it('sends only the fields that changed, in one PUT as XML in UTF-8, and reads back (prints the bytes)', async () => {
    const engine = new FakeEngine();
    engine.fields.set('serverName', 'Old name');
    const answer = await update(engine, {
      serverName: 'Büro Nord é',
      queueBufferSize: 1000, // as the engine holds it: not a change, not sent
      clearGlobalMap: false,
    });
    expect(answer.updated).toBe(true);
    expect(engine.puts()).toBe(1);
    const bytes = engine.bodies[0] as Uint8Array;
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    // Task 1.6: the exact bytes of one update body as sent.
    process.stdout.write(`server_settings.update body (${bytes.length} bytes, UTF-8): ${text}\n`);
    process.stdout.write(
      `server_settings.update body (hex): ${Buffer.from(bytes).toString('hex')}\n`,
    );
    expect(text).toBe(
      '<serverSettings><serverName>Büro Nord é</serverName><clearGlobalMap>false</clearGlobalMap></serverSettings>',
    );
    // ü is c3 bc and é is c3 a9 in UTF-8.
    expect(Buffer.from(bytes).toString('hex')).toContain('42c3bc726f204e6f726420c3a9');
    expect(engine.calls.map((call) => call.method)).toEqual(['GET', 'GET', 'PUT', 'GET']);
    expect(engine.fields.get('serverName')).toBe('Büro Nord é');
    // Everything that was not sent is as it was, the planted mail block among it.
    expect(engine.fields.get('smtpPassword')).toBe(PLANTED_PASSWORD);
    expect(engine.fields.get('queueBufferSize')).toBe('1000');
    expect(answer.viewSha256).toBe((await expectedOf(engine)).viewSha256);
  });

  it('moved: another state than the backup’s or than the one edited from sends nothing', async () => {
    const engine = new FakeEngine();
    const expected = await expectedOf(engine);
    engine.fields.set('queueBufferSize', '2000');
    expect(await update(engine, { serverName: 'New name' }, expected)).toEqual({ updated: false });
    // Only the view moved (a mail flag): still nothing is sent.
    const flagged = new FakeEngine();
    const before = await expectedOf(flagged);
    flagged.fields.delete('smtpHost');
    expect(await update(flagged, { serverName: 'New name' }, before)).toEqual({ updated: false });
    expect(engine.puts() + flagged.puts()).toBe(0);
    // Positive control: with the state as expected the same save is sent.
    expect((await update(new FakeEngine(), { serverName: 'New name' })).updated).toBe(true);
  });

  it.each([
    ['status_400', 'engine_error', 'a 4xx: refused, nothing written'],
    ['status_500', 'save_unverified', 'a 5xx: not known'],
    ['no_answer', 'save_unverified', 'no answer: not known'],
    ['read_back_fails', 'save_unverified', 'the read back fails: not known'],
  ] as const)('%s ends %s and the PUT is never sent again (%s)', async (fault, code, what) => {
    const engine = new FakeEngine();
    const expected = await expectedOf(engine);
    engine.fault = fault;
    const error = await codeOf(update(engine, { serverName: 'New name' }, expected));
    expect(error.code, what).toBe(code);
    expect(engine.puts()).toBe(1);
    expect(error.message).not.toContain('New name');
  });

  it('a `?` stored in place of a character ends stored_differs with the field’s name', async () => {
    const engine = new FakeEngine();
    const expected = await expectedOf(engine);
    engine.fault = 'question_marks';
    const error = await codeOf(
      update(engine, { serverName: 'Büro', queueBufferSize: 7 }, expected),
    );
    expect(error.code).toBe('stored_differs');
    expect(error.fields).toEqual(['serverName']);
    expect(engine.puts()).toBe(1);
  });

  it('a save the engine kept half ends stored_differs with the field that was not kept', async () => {
    const engine = new FakeEngine();
    const expected = await expectedOf(engine);
    engine.fault = 'saves_first_field_only';
    const error = await codeOf(
      update(engine, { environmentName: 'Made-up test', queueBufferSize: 7 }, expected),
    );
    expect(error.code).toBe('stored_differs');
    expect(error.fields).toEqual(['queueBufferSize']);
  });

  it('a mail secret that moved during the save ends stored_differs, by name and never by value', async () => {
    const engine = new FakeEngine();
    const expected = await expectedOf(engine);
    engine.fault = 'moves_mail_password';
    const error = await codeOf(update(engine, { serverName: 'New name' }, expected));
    expect(error.code).toBe('stored_differs');
    expect(error.fields).toEqual(['smtpPassword']);
    const said = JSON.stringify([error.message, error.fields, error.code]);
    expect(said).not.toContain(PLANTED_PASSWORD);
    expect(said).not.toContain('another word');
  });

  it('refuses a field outside the six, an empty text and a forbidden character before any call', async () => {
    const engine = new FakeEngine();
    const expected = await expectedOf(engine);
    const calls = engine.calls.length;
    const refused: [ServerSettingsValues, string][] = [
      [{ smtpHost: 'made-up host' } as unknown as ServerSettingsValues, 'bad_definition'],
      [{ smtpPassword: 'word' } as unknown as ServerSettingsValues, 'bad_definition'],
      [{ serverName: '' }, 'bad_definition'],
      [{}, 'bad_definition'],
      [{ queueBufferSize: 0 }, 'bad_definition'],
      [{ serverName: 'a\u0001b' }, 'forbidden_character'],
      [{ serverName: 'a\ud800b' }, 'forbidden_character'],
    ];
    for (const [fields, code] of refused) {
      expect((await codeOf(update(engine, fields, expected))).code, JSON.stringify(fields)).toBe(
        code,
      );
    }
    expect(engine.calls.length).toBe(calls);
    expect((await update(engine, { serverName: 'a b' }, expected)).updated).toBe(true);
  });

  it('a rollback puts the stored fields back and names a field it cannot put back to "not set"', async () => {
    const engine = new FakeEngine();
    const backup = await runServerSettingsBackup(engine, LIMITS);
    await update(engine, { serverName: 'Made-up name', queueBufferSize: 7, clearGlobalMap: false });
    const pre = await expectedOf(engine);
    const answer = await runServerSettingsRollback(engine, backup, pre.sha256, LIMITS);
    allBodies.push(new TextDecoder().decode(engine.bodies.at(-1)));
    expect(answer).toMatchObject({ updated: true, notRestored: ['serverName'] });
    expect(allBodies.at(-1)).toBe(
      '<serverSettings><clearGlobalMap>true</clearGlobalMap><queueBufferSize>1000</queueBufferSize></serverSettings>',
    );
    expect(engine.fields.get('serverName')).toBe('Made-up name');
    expect(engine.fields.get('queueBufferSize')).toBe('1000');
    // Moved since the person's own backup: nothing is sent.
    const puts = engine.puts();
    expect(await runServerSettingsRollback(engine, backup, pre.sha256, LIMITS)).toEqual({
      updated: false,
    });
    expect(engine.puts()).toBe(puts);
  });

  it('task 1.6: no smtp element is in any body that was sent, and none can be built', () => {
    expect(allBodies.length).toBeGreaterThanOrEqual(10);
    for (const body of allBodies) {
      expect(body).not.toMatch(/smtp/i);
      expect(body).not.toContain('planted');
      expect(serverSettingsBodyFits(body), body).toBe(true);
    }
    // Every subset of the six names builds a body without a mail element; any other name is
    // refused by the builder, and a body that has one is refused by the gate.
    const values: Required<ServerSettingsValues> = {
      environmentName: 'smtp is only a word here',
      serverName: 'Made-up',
      clearGlobalMap: true,
      queueBufferSize: 5,
      loginNotificationEnabled: true,
      loginNotificationMessage: 'Made-up notice',
    };
    for (let mask = 1; mask < 64; mask += 1) {
      const subset = Object.fromEntries(
        SERVER_SETTINGS_ELEMENTS.filter((_, at) => (mask & (1 << at)) !== 0).map((name) => [
          name,
          values[name],
        ]),
      ) as ServerSettingsValues;
      const xml = serverSettingsXml(subset);
      expect([...xml.matchAll(/<([A-Za-z]+)>/g)].map((found) => found[1])).toEqual([
        'serverSettings',
        ...Object.keys(subset),
      ]);
      expect(xml).not.toMatch(/<\/?smtp/i);
    }
    for (const name of ['smtpHost', 'smtpPort', 'smtpUsername', 'smtpPassword', 'smtpFrom']) {
      expect(() => serverSettingsXml({ [name]: 'x' } as unknown as ServerSettingsValues)).toThrow(
        ServerSettingsError,
      );
      expect(serverSettingsBodyFits(`<serverSettings><${name}>x</${name}></serverSettings>`)).toBe(
        false,
      );
    }
  });
});
