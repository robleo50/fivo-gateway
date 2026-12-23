import { describe, expect, it } from 'vitest';
import {
  AddMemberRequestSchema,
  ChannelChangesQuerySchema,
  ChannelChangesResponseSchema,
  CommandSchema,
  EnrollGatewayResponseSchema,
  GatewayInstallSchema,
  LIVE_EVENT_NAMES,
  ChannelSchema,
  LiveChannelsEventSchema,
  LiveCommandEventSchema,
  LiveEnginesEventSchema,
  LiveHelloEventSchema,
  HealthResponseSchema,
  MembersResponseSchema,
  SESSION_COOKIE_NAME,
  SignInRequestSchema,
  buildSha,
} from './index';

describe('@fivo/protocol', () => {
  it('accepts a health response and rejects other shapes', () => {
    expect(HealthResponseSchema.parse({ status: 'ok', build: 'abc123' })).toEqual({
      status: 'ok',
      build: 'abc123',
    });
    expect(HealthResponseSchema.safeParse({ status: 'up' }).success).toBe(false);
  });

  it('reads BUILD_SHA and falls back to unknown', () => {
    expect(buildSha({ BUILD_SHA: 'abc123' })).toBe('abc123');
    expect(buildSha({})).toBe('unknown');
    expect(buildSha({ BUILD_SHA: '  ' })).toBe('unknown');
  });
});

describe('@fivo/protocol M3 schemas', () => {
  const id = '00000000-0000-7000-8000-000000000011';

  it('sign-in takes exactly an e-mail and a password', () => {
    expect(
      SignInRequestSchema.safeParse({ email: 'a@example.invalid', password: 'x' }).success,
    ).toBe(true);
    for (const bad of [
      { email: 'a@example.invalid' },
      { email: 'a@example.invalid', password: '' },
      { email: 'a@example.invalid', password: 'x', remember: true },
      { email: 'a@example.invalid', password: 'x'.repeat(1025) },
    ]) {
      expect(SignInRequestSchema.safeParse(bad).success).toBe(false);
    }
  });

  it('add-member lower-cases and trims the e-mail and refuses unknown roles and fields', () => {
    expect(
      AddMemberRequestSchema.parse({ email: '  New@Example.invalid ', role: 'analyst' }),
    ).toEqual({ email: 'new@example.invalid', role: 'analyst' });
    for (const bad of [
      { email: 'not-an-email', role: 'analyst' },
      { email: 'a@example.invalid', role: 'owner' },
      { email: 'a@example.invalid', role: 'admin', level: 'operator' },
      { email: 'a@example.invalid', role: 'admin', facilityId: 'x' },
    ]) {
      expect(AddMemberRequestSchema.safeParse(bad).success).toBe(false);
    }
  });

  it('a member answer has no room for a password field', () => {
    const member = {
      membershipId: id,
      userId: id,
      email: 'a@example.invalid',
      displayName: 'Made-up',
      disabled: false,
      level: 'organization',
      facilityId: null,
      role: 'admin',
    };
    expect(MembersResponseSchema.safeParse({ members: [member] }).success).toBe(true);
    expect(
      MembersResponseSchema.safeParse({ members: [{ ...member, password_hash: 'x' }] }).success,
    ).toBe(false);
  });

  it('names the session cookie with the __Host- prefix', () => {
    expect(SESSION_COOKIE_NAME).toBe('__Host-fivo_session');
  });
});

describe('@fivo/protocol M5b live schemas', () => {
  const id = '00000000-0000-7000-8000-000000000011';
  const time = '2026-12-07T12:00:00.000Z';
  const channel = {
    id,
    channelId: 'made-up-channel',
    name: 'Made-up channel',
    state: 'STARTED',
    received: 1,
    filtered: 0,
    sent: 1,
    errored: 0,
    queued: 0,
    updatedAt: time,
    group: null,
    deployedAt: null,
    deployedRevision: null,
    savesSinceDeploy: null,
    codeTemplatesChanged: null,
    lifetime: null,
  };

  it('M17 F8: a channel row carries its group as id and name, or null; never without the key', () => {
    const grouped = { ...channel, group: { id: 'made-up-group', name: 'Made-up group' } };
    expect(LiveChannelsEventSchema.safeParse({ engineId: id, channels: [grouped] }).success).toBe(
      true,
    );
    const unnamed = { ...channel, group: { id: 'made-up-group', name: null } };
    expect(ChannelSchema.safeParse(unnamed).success).toBe(true);
    const described = { ...channel, group: { id: 'g', name: 'n', description: 'made-up' } };
    expect(ChannelSchema.safeParse(described).success).toBe(false);
    // M27: a deployment and lifetime counters, each a value or null; a lifetime counter may
    // be null by itself; the keys are never left out.
    const deployed = {
      ...channel,
      deployedAt: '2026-12-20T10:00:00.000Z',
      deployedRevision: 5,
      savesSinceDeploy: 2,
      codeTemplatesChanged: true,
      lifetime: { received: 10, filtered: 0, sent: 9, errored: null },
    };
    expect(ChannelSchema.safeParse(deployed).success).toBe(true);
    expect(ChannelSchema.safeParse({ ...deployed, deployedRevision: null }).success).toBe(true);
    const { lifetime: _lifetime, ...noLifetime } = deployed;
    void _lifetime;
    expect(ChannelSchema.safeParse(noLifetime).success).toBe(false);
    expect(ChannelSchema.safeParse({ ...deployed, lifetime: { received: 10 } }).success).toBe(
      false,
    );
    const { group: _group, ...without } = channel;
    void _group;
    expect(ChannelSchema.safeParse(without).success).toBe(false);
  });

  it('names the six events', () => {
    expect(LIVE_EVENT_NAMES).toEqual([
      'hello',
      'channels',
      'command',
      'engines',
      'gateways',
      'alerts',
    ]);
  });

  it('accepts each event and refuses extra fields', () => {
    expect(LiveHelloEventSchema.safeParse({ serverTime: time }).success).toBe(true);
    expect(LiveHelloEventSchema.safeParse({ serverTime: time, org: id }).success).toBe(false);
    expect(LiveChannelsEventSchema.safeParse({ engineId: id, channels: [channel] }).success).toBe(
      true,
    );
    expect(
      LiveChannelsEventSchema.safeParse({ engineId: id, channels: [{ ...channel, engineId: id }] })
        .success,
    ).toBe(false);
    expect(LiveEnginesEventSchema.safeParse({ engineIds: [id] }).success).toBe(true);
    expect(LiveEnginesEventSchema.safeParse({ engineIds: ['made-up name'] }).success).toBe(false);
    expect(LiveCommandEventSchema).toBe(CommandSchema);
  });

  it('a polled channel carries its engine; since is an ISO time', () => {
    expect(
      ChannelChangesResponseSchema.safeParse({
        serverTime: time,
        channels: [{ ...channel, engineId: id }],
      }).success,
    ).toBe(true);
    expect(
      ChannelChangesResponseSchema.safeParse({ serverTime: time, channels: [channel] }).success,
    ).toBe(false);
    expect(ChannelChangesQuerySchema.safeParse({}).success).toBe(true);
    expect(ChannelChangesQuerySchema.safeParse({ since: time }).success).toBe(true);
    expect(ChannelChangesQuerySchema.safeParse({ since: 'yesterday' }).success).toBe(false);
  });
});

describe('@fivo/protocol M8 enrollment answer with the install info', () => {
  // Made-up values.
  const answer = {
    gatewayId: '09000000-0000-4000-8000-000000000001',
    token: 'made-up-one-time-token',
    expiresAt: '2026-12-09T15:00:00.000Z',
  };
  const install = {
    version: 'gateway-v1.2.3',
    linuxSha256: 'a1'.repeat(32),
    windowsSha256: 'b2'.repeat(32),
  };

  it('install is optional and nullable: an answer without it still parses', () => {
    expect(EnrollGatewayResponseSchema.parse(answer)).toEqual(answer);
    expect(EnrollGatewayResponseSchema.parse({ ...answer, install: null }).install).toBeNull();
    expect(EnrollGatewayResponseSchema.parse({ ...answer, install }).install).toEqual(install);
  });

  it('refuses a release tag or a hash that is not in its form', () => {
    for (const bad of [
      { ...install, version: 'v1.2.3' },
      { ...install, version: "gateway-v1.2.3'; made-up" },
      { ...install, version: 'gateway-v1.2.3\n' },
      { ...install, linuxSha256: 'A1'.repeat(32) },
      { ...install, windowsSha256: 'b2'.repeat(31) },
      { ...install, windowsSha256: `${'b2'.repeat(32)}'` },
      { version: install.version, linuxSha256: install.linuxSha256 },
      { ...install, more: 'made-up' },
    ]) {
      expect(GatewayInstallSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
      expect(EnrollGatewayResponseSchema.safeParse({ ...answer, install: bad }).success).toBe(
        false,
      );
    }
  });
});
