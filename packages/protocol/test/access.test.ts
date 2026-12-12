import { describe, expect, it } from 'vitest';
import {
  ACCESS_ACTIONS,
  accessActionOf,
  accessEventSchema,
  accessPassSchema,
  accessUserSchema,
  joinAccess,
  splitAccess,
} from '../src/access';
import type { AccessPass } from '../src/access';

const pass = (over: Partial<AccessPass> = {}): AccessPass => ({
  engine_id: 'eng-1',
  taken_at: 1_800_000_000_000,
  complete: true,
  error_code: null,
  users: [],
  events: [],
  own_counts: [],
  pruner: null,
  cursor_sent: 10,
  cursor_reached: 20,
  head: 20,
  ...over,
});
const event = {
  id: 11,
  at: 1_800_000_000_000,
  level: 'information',
  action: 'login',
  outcome: 'success',
  user_id: 2,
  ip_address: '203.0.113.5',
  channel_id: null,
} as const;

describe('access action codes (M13 CC4)', () => {
  it('maps the Mirth 4.5.2 event names to the fixed list', () => {
    expect(ACCESS_ACTIONS).toHaveLength(15);
    const cases: [string, 'success' | 'failure', string][] = [
      ['Login', 'success', 'login'],
      ['Login', 'failure', 'login_failed'],
      ['Logout', 'success', 'logout'],
      ['Logged out due to inactivity', 'success', 'session_timeout'],
      ['Update user', 'success', 'user_changed'],
      ["Update a user's password", 'success', 'user_changed'],
      ['Deploy channels', 'success', 'channel_deployed'],
      ['Update channel', 'success', 'channel_changed'],
      ['Remove channel', 'success', 'channel_removed'],
      ['Get message content', 'success', 'message_viewed'],
      ['Accessed PHI', 'success', 'message_viewed'],
      ['Get messages by page limit', 'success', 'message_searched'],
      ['Queried PHI', 'success', 'message_searched'],
      ['Export all messages', 'success', 'message_exported'],
      ['Reprocess messages', 'success', 'message_reprocessed'],
      ['Remove all messages', 'success', 'message_removed'],
      ['Set server settings', 'success', 'settings_changed'],
      ['  SET PLUGIN PROPERTIES ', 'success', 'settings_changed'],
      ['Get status', 'success', 'other'],
      ['constructor', 'success', 'other'],
      ['', 'failure', 'other'],
    ];
    for (const [name, outcome, action] of cases) {
      expect(accessActionOf(name, outcome), name).toBe(action);
    }
  });
});

describe('access frame (M13 CC4)', () => {
  it('has no field for an attribute, a name, an e-mail address or a password', () => {
    expect(accessEventSchema.safeParse(event).success).toBe(true);
    for (const extra of [
      { attributes: { filter: 'planted' } },
      { name: 'Login' },
      { patient_id: 'x' },
      { message_id: 1 },
    ]) {
      expect(accessEventSchema.safeParse({ ...event, ...extra }).success).toBe(false);
    }
    const user = {
      mirth_user_id: 2,
      username: 'made.up',
      first_name: 'Made',
      last_name: 'Up',
      role_text: null,
      last_login_at: null,
      is_gateway_account: false,
    };
    expect(accessUserSchema.safeParse(user).success).toBe(true);
    for (const extra of [{ email: 'a@example.test' }, { phone_number: '1' }, { password: 'x' }]) {
      expect(accessUserSchema.safeParse({ ...user, ...extra }).success).toBe(false);
    }
    expect(accessEventSchema.safeParse({ ...event, ip_address: 'not an ip' }).success).toBe(false);
  });

  it('checks the cursor and the completeness word', () => {
    expect(accessPassSchema.safeParse(pass({ events: [event] })).success).toBe(true);
    expect(accessPassSchema.safeParse(pass({ cursor_reached: 5 })).success).toBe(false);
    expect(accessPassSchema.safeParse(pass({ complete: false })).success).toBe(false);
    expect(
      accessPassSchema.safeParse(pass({ complete: false, error_code: 'behind' })).success,
    ).toBe(true);
    // An event outside the window the pass says it read.
    expect(accessPassSchema.safeParse(pass({ events: [{ ...event, id: 21 }] })).success).toBe(
      false,
    );
    expect(accessPassSchema.safeParse({ ...pass(), attributes: {} }).success).toBe(false);
  });

  it('cuts a pass into parts and joins them again', () => {
    const events = Array.from({ length: 5000 }, (_, i) => ({ ...event, id: 11 + i }));
    const big = pass({ events, cursor_reached: 5010, head: 5010 });
    const frames = splitAccess(big, 7);
    expect(frames.length).toBeGreaterThan(1);
    expect(frames.every((f) => f.pass === 7 && f.parts === frames.length)).toBe(true);
    expect(joinAccess(frames.map((f) => f.data))).toEqual(big);
    expect(joinAccess(['{"engine_id":'])).toBeUndefined();
    expect(joinAccess([JSON.stringify({ ...big, extra: 1 })])).toBeUndefined();
  });
});
