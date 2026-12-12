import { describe, expect, it } from 'vitest';
import { joinAccess } from '@fivo/protocol';
import type { AccessPass, EngineConfig, Payload } from '@fivo/protocol';
import { AccessSync } from '../src/access';
import type { CursorStore } from '../src/access';

// A made-up engine. The planted values must never reach a frame or a log line.
const PLANTED = ['planted@example.test', '555-0100-PLANTED', 'PLANTED-HASH', 'PLANTED-ATTRIBUTE'];
const ENGINE = '00000000-0000-4000-8000-0000000000e1';
const DAY = Date.UTC(2026, 11, 10);

interface Fake {
  events: Record<string, unknown>[];
  users?: unknown;
  failUsers?: boolean;
  pruner?: Record<string, string>;
}
const mirthEvent = (id: number, userId: number, over: Record<string, unknown> = {}) => ({
  id,
  eventTime: { time: DAY + id * 1000, timezone: 'UTC' },
  level: 'INFORMATION',
  name: 'Get status',
  attributes: { entry: [{ string: ['filter', 'PLANTED-ATTRIBUTE'] }] },
  outcome: 'SUCCESS',
  userId,
  ipAddress: '203.0.113.5',
  patientId: 'PLANTED-ATTRIBUTE',
  ...over,
});
const USERS = {
  list: {
    user: [
      {
        id: 1,
        username: 'Admin',
        email: 'planted@example.test',
        phoneNumber: '555-0100-PLANTED',
        passwordHash: 'PLANTED-HASH',
        firstName: 'Ada',
        lastName: 'Min',
      },
      { id: 2, username: 'made.up', description: 'PLANTED-ATTRIBUTE' },
    ],
  },
};

function harness(fake: Fake, cursors: Record<string, number> = {}) {
  const frames: Payload<'access'>[] = [];
  const logs: string[] = [];
  const calls: string[] = [];
  let up = true;
  const store: CursorStore = {
    read: () => ({ ...cursors }),
    write: (next) => {
      for (const key of Object.keys(cursors)) delete cursors[key];
      Object.assign(cursors, next);
    },
  };
  const log = (event: string, fields?: unknown) => logs.push(`${event} ${JSON.stringify(fields)}`);
  const sync = new AccessSync({
    session: () => ({
      call: (spec) => {
        const query = spec.query ?? {};
        calls.push(`${spec.path}?${new URLSearchParams(query).toString()}`);
        const answer = (body: unknown) =>
          Promise.resolve({ status: 200, body: JSON.stringify(body) });
        if (spec.path === '/api/users') {
          return fake.failUsers
            ? Promise.resolve({ status: 500, body: '' })
            : answer(fake.users ?? USERS);
        }
        if (spec.path === '/api/events') {
          const min = Number(query.minEventId ?? 0);
          const max = Number(query.maxEventId ?? Number.MAX_SAFE_INTEGER);
          const page = fake.events
            .filter((e) => (e.id as number) >= min && (e.id as number) <= max)
            .sort((a, b) => (b.id as number) - (a.id as number))
            .slice(0, Number(query.limit));
          return answer({ list: { event: page } });
        }
        const key = query.propertyKeys as string;
        const value = fake.pruner?.[key];
        return value === undefined
          ? Promise.resolve({ status: 404, body: '' })
          : answer({ properties: { property: { '@name': key, $: value } } });
      },
    }),
    send: (payload) => {
      if (up) frames.push(payload);
      return Promise.resolve(up);
    },
    now: () => DAY + 86_400_000,
    log: { info: log, warn: log, error: log },
    ownUsername: () => Promise.resolve('admin'),
    cursors: store,
    intervalMs: 3_600_000,
  });
  sync.configure([{ engine_id: ENGINE } as EngineConfig]);
  const passes = (): AccessPass[] => {
    const out: AccessPass[] = [];
    let parts: string[] = [];
    for (const frame of frames) {
      parts.push(frame.data);
      if (frame.part === frame.parts) {
        out.push(joinAccess(parts) as AccessPass);
        parts = [];
      }
    }
    return out;
  };
  return { sync, frames, logs, calls, cursors, passes, link: (on: boolean) => (up = on) };
}

describe('gateway access pass (M13 CC4)', () => {
  it('sends users and events without e-mail, phone, password data or attributes', async () => {
    const h = harness({
      events: [
        mirthEvent(1, 2, { name: 'Login', outcome: 'FAILURE' }),
        mirthEvent(2, 2, { name: 'Login' }),
        mirthEvent(3, 1),
        mirthEvent(4, 2, {
          name: 'Get message content',
          channelId: '11111111-2222-4333-8444-555555555555',
        }),
        mirthEvent(5, 1, { name: 'Get events', outcome: 'FAILURE' }),
        mirthEvent(6, 1),
      ],
      pruner: { enabled: 'true', pruneEvents: 'true', maxEventAge: '30', archiveEnabled: 'false' },
    });
    await h.sync.run(ENGINE);
    h.sync.stop();
    const [pass] = h.passes();
    expect(pass).toBeDefined();
    expect(pass?.complete).toBe(true);
    expect(pass?.users).toEqual([
      {
        mirth_user_id: 1,
        username: 'Admin',
        first_name: 'Ada',
        last_name: 'Min',
        role_text: null,
        last_login_at: null,
        is_gateway_account: true,
      },
      {
        mirth_user_id: 2,
        username: 'made.up',
        first_name: null,
        last_name: null,
        role_text: null,
        last_login_at: null,
        is_gateway_account: false,
      },
    ]);
    // The gateway's own events (user 1) are counted per day and action, never listed.
    expect(pass?.events.map((e) => [e.id, e.action, e.outcome, e.user_id])).toEqual([
      [1, 'login_failed', 'failure', 2],
      [2, 'login', 'success', 2],
      [4, 'message_viewed', 'success', 2],
    ]);
    expect(pass?.events[2]?.channel_id).toBe('11111111-2222-4333-8444-555555555555');
    expect(pass?.own_counts).toEqual([
      { day: '2026-12-10', action: 'other', events: 3, failures: 1 },
    ]);
    expect(pass?.pruner).toEqual({
      enabled: true,
      prune_events: true,
      max_event_age_days: 30,
      archive_enabled: false,
    });
    expect([pass?.cursor_sent, pass?.cursor_reached, pass?.head]).toEqual([0, 6, 6]);
    expect(h.cursors[ENGINE]).toBe(6);
    const everything = JSON.stringify(h.frames) + h.logs.join('\n');
    for (const planted of PLANTED) expect(everything).not.toContain(planted);
    expect(everything).not.toContain('attributes');
    // No user name in a log line.
    expect(h.logs.join('\n')).not.toMatch(/admin|made\.up/i);
  });

  it('resumes from the stored cursor after a restart and moves it only when the link took the pass', async () => {
    const events = Array.from({ length: 700 }, (_, i) => mirthEvent(i + 1, 2, { name: 'Login' }));
    const cursors: Record<string, number> = {};
    const first = harness({ events }, cursors);
    await first.sync.run(ENGINE);
    first.sync.stop();
    expect(first.passes()[0]?.events).toHaveLength(700);
    expect(cursors[ENGINE]).toBe(700);

    // A restart: a new pass object, the same state folder, 40 new events on the engine.
    for (let id = 701; id <= 740; id++) events.push(mirthEvent(id, 2));
    const second = harness({ events }, cursors);
    second.link(false);
    await second.sync.run(ENGINE);
    // The link was down: nothing was taken, so the cursor did not move.
    expect(second.frames).toHaveLength(0);
    expect(cursors[ENGINE]).toBe(700);
    second.link(true);
    const before = second.calls.length;
    await second.sync.run(ENGINE);
    second.sync.stop();
    const passes = second.passes();
    expect([passes[0]?.cursor_sent, passes[0]?.cursor_reached]).toEqual([700, 740]);
    expect(passes[0]?.events.map((e) => e.id)).toEqual(
      Array.from({ length: 40 }, (_, i) => 701 + i),
    );
    // The waiting pass was sent again, not read again; then the next pass found nothing new.
    expect([passes[1]?.cursor_sent, passes[1]?.cursor_reached]).toEqual([740, 740]);
    expect(second.calls.slice(before).filter((c) => c.includes('minEventId'))).toHaveLength(0);
    expect(cursors[ENGINE]).toBe(740);
  });

  it('starts a first pass below the newest event, stays behind honestly, and goes back when the hub refuses', async () => {
    const events = Array.from({ length: 30 }, (_, i) => mirthEvent(20_000 + i, 2));
    const h = harness({ events });
    await h.sync.run(ENGINE);
    const [pass] = h.passes();
    // Newest 20029, first backlog 5000 ids: a pass of ten windows reaches the newest event.
    expect([pass?.cursor_sent, pass?.cursor_reached, pass?.complete]).toEqual([
      15_029,
      20_029,
      true,
    ]);
    expect(pass?.events).toHaveLength(30);
    h.sync.rejected(ENGINE);
    expect(h.cursors[ENGINE]).toBe(15_029);
    h.sync.stop();

    // A stored cursor far below the newest event: ten windows a pass, said as `behind`.
    const far = harness({ events }, { [ENGINE]: 100 });
    await far.sync.run(ENGINE);
    far.sync.stop();
    const [behind] = far.passes();
    expect([behind?.cursor_sent, behind?.cursor_reached]).toEqual([100, 5100]);
    expect([behind?.complete, behind?.error_code]).toEqual([false, 'behind']);
  });

  it('reads no event while its own account is unknown, and removes no user', async () => {
    const h = harness({ events: [mirthEvent(1, 2)], failUsers: true });
    await h.sync.run(ENGINE);
    h.sync.stop();
    const [pass] = h.passes();
    expect(pass?.users).toBeNull();
    expect(pass?.events).toEqual([]);
    expect([pass?.complete, pass?.error_code, pass?.pruner]).toEqual([false, 'users_failed', null]);
    expect(h.calls.some((c) => c.startsWith('/api/events'))).toBe(false);
  });
});
