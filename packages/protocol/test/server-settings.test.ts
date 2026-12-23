import { describe, expect, it } from 'vitest';
import {
  serverSettingsFieldsSchema,
  serverSettingsReadSchema,
  serverSettingsRollbackArgsSchema,
  serverSettingsUpdateArgsSchema,
  serverSettingsWarning,
} from '../src/server-settings';

// M20 U8c, task 1.2: the frames of the server settings commands are strict. All values made up.

const digest = 'b'.repeat(64);

describe('server settings frames', () => {
  it('takes the six names, at least one, and no other', () => {
    const all = {
      environmentName: 'Made-up test',
      serverName: 'Büro Nord',
      clearGlobalMap: false,
      queueBufferSize: 500,
      loginNotificationEnabled: true,
      loginNotificationMessage: 'Made-up notice\nsecond line',
    };
    expect(serverSettingsFieldsSchema.parse(all)).toEqual(all);
    expect(serverSettingsFieldsSchema.safeParse({ queueBufferSize: 1 }).success).toBe(true);
    const refused: unknown[] = [
      {},
      { smtpHost: 'made-up host' },
      { serverName: 'a', smtpPassword: 'made-up word' },
      { administratorAutoLogoutIntervalEnabled: true },
      { serverName: '' },
      { serverName: ' padded ' },
      { serverName: 'a\u0001b' },
      { serverName: 'x'.repeat(256) },
      { queueBufferSize: 0 },
      { queueBufferSize: 1.5 },
      { queueBufferSize: '5' },
      { clearGlobalMap: 'true' },
      { loginNotificationMessage: '' },
      { serverName: null },
    ];
    for (const fields of refused) {
      expect(serverSettingsFieldsSchema.safeParse(fields).success, JSON.stringify(fields)).toBe(
        false,
      );
    }
  });

  it('the update and the rollback frames take no extra key and need their digests', () => {
    const update = {
      fields: { serverName: 'Made-up name' },
      expected_view_sha256: digest,
      expected_sha256: digest,
    };
    expect(serverSettingsUpdateArgsSchema.safeParse(update).success).toBe(true);
    const rollback = { definition: '{"serverSettings":{}}', expected_sha256: digest };
    expect(serverSettingsRollbackArgsSchema.safeParse(rollback).success).toBe(true);
    for (const bad of [
      { ...update, more: 1 },
      { ...update, expected_sha256: 'short' },
      { fields: update.fields, expected_sha256: digest },
      { ...update, fields: {} },
    ]) {
      expect(serverSettingsUpdateArgsSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(
        false,
      );
    }
    for (const bad of [{ ...rollback, more: 1 }, { definition: rollback.definition }]) {
      expect(serverSettingsRollbackArgsSchema.safeParse(bad).success).toBe(false);
    }
  });

  it('the read answer has no place for a mail value: flags only, strict', () => {
    const read = {
      fields: {
        environmentName: null,
        serverName: 'Made-up name',
        clearGlobalMap: true,
        queueBufferSize: 1000,
        loginNotificationEnabled: false,
        loginNotificationMessage: null,
      },
      smtp_host_set: true,
      smtp_user_set: false,
      smtp_password_set: true,
      digest,
    };
    expect(serverSettingsReadSchema.safeParse(read).success).toBe(true);
    for (const extra of ['smtpHost', 'smtpUsername', 'smtpPassword', 'smtp_host']) {
      expect(serverSettingsReadSchema.safeParse({ ...read, [extra]: 'x' }).success).toBe(false);
      expect(
        serverSettingsReadSchema.safeParse({ ...read, fields: { ...read.fields, [extra]: 'x' } })
          .success,
      ).toBe(false);
    }
  });

  it('a warning names the field and never repeats the notice text', () => {
    const notice = 'Made-up notice words';
    const said = [
      serverSettingsWarning('loginNotificationMessage', notice),
      serverSettingsWarning('loginNotificationEnabled', true),
      serverSettingsWarning('queueBufferSize', 5),
      serverSettingsWarning('clearGlobalMap', false),
    ];
    expect(said.join(' ')).not.toContain(notice);
  });
});
