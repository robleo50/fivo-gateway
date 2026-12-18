import { generateKeyPairSync, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  fromBase64Url,
  open,
  openInstallJournal,
  openRenewalPair,
  openStoreBackup,
} from '@fivo/protocol';
import { makeSelfSignedCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import type { TestCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import { InstallJournals } from '../src/install-journal';
import type { InstallJournal } from '../src/install-journal';
import { RenewalStore } from '../src/renewal-store';
import { StateDir } from '../src/state';
import { STORE_BACKUPS_KEPT, StoreBackups } from '../src/store-backups';
import type { StoreBackup } from '../src/store-backups';

// M15 R3 (tasks 4.2, 4.3): the sealed backup of both stores and the journal of an install.
// Keys and certificates are made in this run; names are made up.

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const OTHER_ENGINE = '44444444-4444-4444-8444-444444444444';
const PRINT = (letter: string) => letter.repeat(64);

let made: TestCertificate;
beforeAll(() => {
  made = makeSelfSignedCertificate('made-up-backup');
});

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function sealingKeys() {
  const pair = generateKeyPairSync('x25519');
  return {
    sealingPublicKey: pair.publicKey.export({ format: 'jwk' }).x ?? '',
    sealingPrivateKey: () => fromBase64Url(pair.privateKey.export({ format: 'jwk' }).d ?? ''),
  };
}

function harness(keys = sealingKeys()) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-install-files-'));
  dirs.push(dir);
  const state = new StateDir(dir);
  const deps = { state, orgId: ORG, gatewayId: GATEWAY, ...keys };
  return {
    dir,
    state,
    keys,
    backups: new StoreBackups(deps),
    journals: new InstallJournals(deps),
    pairs: new RenewalStore({ ...deps, now: () => Date.now() }),
  };
}

const backupOf = (renewalId: string, madeAt: number, engineId = ENGINE): StoreBackup => ({
  renewal_id: renewalId,
  engine_id: engineId,
  alias: 'made-up-alias',
  old_fingerprint: PRINT('a'),
  new_fingerprint: PRINT('b'),
  made_at: madeAt,
  local: [{ alias: 'made-up-alias', certificate: made.cert, key: made.key }],
  trusted: [{ alias: 'made-up-twin', certificate: made.cert }],
});

const journalOf = (renewalId: string, extra: Partial<InstallJournal> = {}): InstallJournal => ({
  engine_id: ENGINE,
  renewal_id: renewalId,
  command_id: randomUUID(),
  kind: 'install',
  alias: 'made-up-alias',
  old_fingerprint: PRINT('a'),
  new_fingerprint: PRINT('b'),
  step: 'started',
  trusted_changed: true,
  channels: [
    { channel_id: randomUUID(), state: 'PAUSED', redeploy_begun: false },
    { channel_id: randomUUID(), state: 'STARTED', redeploy_begun: true },
  ],
  started_at: 1_797_000_000_000,
  ...extra,
});

const sealedOf = (dir: string, name: string) => {
  const header = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8')) as {
    enc: string;
    ct: string;
  };
  return { enc: header.enc, ct: header.ct };
};

const modeOf = (file: string): number => fs.statSync(file).mode & 0o777;

describe('the sealed backup of both certificate stores', () => {
  it('keeps both stores whole, sealed, with no PEM or key text in the file', async () => {
    const h = harness();
    const renewalId = randomUUID();
    const backup = backupOf(renewalId, 1_797_000_000_000);
    await h.backups.put(backup);
    expect(await h.backups.get(ENGINE, renewalId)).toEqual(backup);

    const file = path.join(h.dir, `store-backup-${renewalId}.sealed`);
    const text = fs.readFileSync(file, 'utf8');
    expect(text).not.toContain('-----BEGIN');
    expect(text).not.toContain(made.key.split('\n')[1]);
    expect(text).not.toContain(made.cert.split('\n')[1]);
    expect(text).not.toContain('made-up-alias');
    // Windows keeps no group and other bits: the mode is checked where it exists.
    if (process.platform !== 'win32') expect(modeOf(file)).toBe(0o600);

    // Asked for as another engine's, or for another renewal: never handed over.
    expect(await h.backups.get(OTHER_ENGINE, renewalId)).toBe('unreadable');
    expect(await h.backups.get(ENGINE, randomUUID())).toBe('missing');
    // Another gateway's sealing key: unreadable, a fixed word.
    const stranger = new StoreBackups({
      state: h.state,
      orgId: ORG,
      gatewayId: GATEWAY,
      ...sealingKeys(),
    });
    expect(await stranger.get(ENGINE, renewalId)).toBe('unreadable');
    // A cut file.
    fs.writeFileSync(file, text.slice(0, text.length - 40));
    expect(await h.backups.get(ENGINE, renewalId)).toBe('unreadable');
  });

  it(`keeps the last ${STORE_BACKUPS_KEPT} per engine, and never drops one on hold or of an unfinished renewal`, async () => {
    const h = harness();
    const ids: string[] = [];
    for (let n = 0; n < 9; n++) {
      ids.push(randomUUID());
      await h.backups.put(backupOf(ids[n] as string, 1_797_000_000_000 + n * 1000));
    }
    const other = randomUUID();
    await h.backups.put(backupOf(other, 1_000, OTHER_ENGINE));
    // The oldest is of a renewal that ended `rollback_failed`; the second oldest is of a
    // renewal whose journal is unfinished.
    expect(h.backups.setHold(ids[0] as string, true)).toBe(true);
    const gone = h.backups.prune(ENGINE, new Set([ids[1] as string]));
    expect(gone.sort()).toEqual([ids[2], ids[3]].sort());
    const left = h.backups.list().map((one) => one.renewalId);
    expect(left.sort()).toEqual([ids[0], ids[1], ...ids.slice(4), other].sort());
    // The held backup still opens, and is dropped once it is freed and old.
    expect(await h.backups.get(ENGINE, ids[0] as string)).not.toBe('unreadable');
    h.backups.setHold(ids[0] as string, false);
    expect(h.backups.prune(ENGINE).sort()).toEqual([ids[0], ids[1]].sort());
    // Another engine's backup is not counted and not touched.
    expect(await h.backups.get(OTHER_ENGINE, other)).not.toBe('missing');
    // A file whose header cannot be read is nobody's to drop.
    const broken = randomUUID();
    fs.writeFileSync(path.join(h.dir, `store-backup-${broken}.sealed`), '{"v":1');
    expect(h.backups.prune(ENGINE)).toEqual([]);
    expect(h.backups.setHold(broken, true)).toBe(false);
    expect(h.backups.list().find((one) => one.renewalId === broken)?.engineId).toBeNull();
  });
});

describe('the journal of an install', () => {
  it('is written at every step, sealed, and holds ids, fingerprints, the step and channel states only', async () => {
    const h = harness();
    const renewalId = randomUUID();
    const journal = journalOf(renewalId);
    await h.journals.write(journal);
    expect(await h.journals.read(ENGINE)).toEqual(journal);
    await h.journals.write({ ...journal, step: 'local_put' });
    expect(await h.journals.read(ENGINE)).toMatchObject({ step: 'local_put' });
    expect(h.journals.list()).toEqual([{ engineId: ENGINE, renewalId }]);
    const file = path.join(h.dir, `install-journal-${ENGINE}.sealed`);
    if (process.platform !== 'win32') expect(modeOf(file)).toBe(0o600);
    expect(fs.readFileSync(file, 'utf8')).not.toContain('made-up-alias');

    // No field can carry a PEM or a key: the schema is strict.
    const withKey = { ...journal, key_pem: made.key } as unknown as InstallJournal;
    await expect(h.journals.write(withKey)).rejects.toThrow();
    const withState = {
      ...journal,
      channels: [{ channel_id: randomUUID(), state: made.cert, redeploy_begun: false }],
    } as unknown as InstallJournal;
    await expect(h.journals.write(withState)).rejects.toThrow();

    h.journals.remove(ENGINE);
    expect(await h.journals.read(ENGINE)).toBe('missing');
    expect(h.journals.list()).toEqual([]);
  });

  it('a journal that cannot be read is reported and stays where it is', async () => {
    const h = harness();
    await h.journals.write(journalOf(randomUUID()));
    const file = path.join(h.dir, `install-journal-${ENGINE}.sealed`);
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('"ct":"', '"ct":"AAAA'));
    expect(await h.journals.read(ENGINE)).toBe('unreadable');
    expect(fs.existsSync(file)).toBe(true);
    fs.writeFileSync(file, 'not a journal');
    expect(await h.journals.read(ENGINE)).toBe('unreadable');
    expect(h.journals.list()).toEqual([{ engineId: ENGINE, renewalId: null }]);
    expect(fs.existsSync(file)).toBe(true);
  });
});

describe('purpose strings', () => {
  it('a backup, a journal, a pending pair and credentials: none opens as another', async () => {
    const h = harness();
    const renewalId = randomUUID();
    await h.backups.put(backupOf(renewalId, 1_797_000_000_000));
    await h.journals.write(journalOf(renewalId));
    await h.pairs.put({
      renewal_id: renewalId,
      engine_id: ENGINE,
      alias: 'made-up-alias',
      old_fingerprint: PRINT('a'),
      new_fingerprint: PRINT('b'),
      certificate_pem: made.cert,
      key_pem: made.key,
      not_before: 1,
      not_after: 2,
      key_algorithm: 'rsa',
      key_size: 2048,
      keep_until: Date.now() + 86_400_000,
      made_at: Date.now(),
    });
    const key = h.keys.sealingPrivateKey();
    const binding = { orgId: ORG, gatewayId: GATEWAY, engineId: ENGINE, renewalId };
    const files = {
      backup: sealedOf(h.dir, `store-backup-${renewalId}.sealed`),
      journal: sealedOf(h.dir, `install-journal-${ENGINE}.sealed`),
      pair: sealedOf(h.dir, `renewal-${renewalId}.sealed`),
    };
    const openers = {
      backup: openStoreBackup,
      journal: openInstallJournal,
      pair: openRenewalPair,
      credentials: open,
    };
    const opened: string[] = [];
    for (const [kind, sealed] of Object.entries(files)) {
      for (const [as, opener] of Object.entries(openers)) {
        const result = await opener(key, binding, sealed).then(
          () => 'opens',
          () => 'refused',
        );
        opened.push(`${kind} as ${as}: ${result}`);
      }
    }
    expect(opened).toEqual([
      'backup as backup: opens',
      'backup as journal: refused',
      'backup as pair: refused',
      'backup as credentials: refused',
      'journal as backup: refused',
      'journal as journal: opens',
      'journal as pair: refused',
      'journal as credentials: refused',
      'pair as backup: refused',
      'pair as journal: refused',
      'pair as pair: opens',
      'pair as credentials: refused',
    ]);
    // The same ids with another renewal: a backup opens for its own renewal only.
    await expect(
      openStoreBackup(key, { ...binding, renewalId: randomUUID() }, files.backup),
    ).rejects.toThrow();
  });
});
