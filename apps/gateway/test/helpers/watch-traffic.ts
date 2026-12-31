import type {
  FakePluginEngine,
  PluginConnector,
} from '../../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import type { InstallJournal, InstallJournals } from '../../src/install-journal';

// The watch after a certificate change (`#verify`), for `install` and `assign` alike. The
// counters move as a real engine moves them: a message a sender cannot send yet raises
// RECEIVED and the queue together, and SENT stands still.

export interface WatchCase {
  name: string;
  side: 'sender' | 'listener';
  /** The counters before the change. */
  start?: Partial<Pick<PluginConnector, 'received' | 'sent' | 'queued'>>;
  /** Before the nth reading of the watch is answered; the first one is what it compares with. */
  move: (one: PluginConnector, reading: number) => void;
  verify: 'ok' | 'verified_idle' | 'failed';
  watchMs: number;
  /** The readings it must take, where that is the point. */
  readings?: number;
}

const queueOne = (one: PluginConnector) => {
  one.received++;
  one.queued++;
};
const sendOne = (one: PluginConnector) => {
  one.queued--;
  one.sent++;
};

export const WATCH_CASES: WatchCase[] = [
  {
    // Seen live on 31 Dec 2026 (Mirth 4.5.2): a wrong trusted certificate, queue always on.
    name: 'a sender that receives and queues but sends nothing: failed, and put back',
    side: 'sender',
    start: { received: 101, sent: 101 },
    move: queueOne,
    verify: 'failed',
    watchMs: 250,
  },
  {
    name: 'a healthy sender caught once with a message in its queue: ok',
    side: 'sender',
    move: (one, reading) => {
      if (reading === 2) queueOne(one);
      if (reading === 3) sendOne(one);
    },
    verify: 'ok',
    watchMs: 250,
  },
  {
    name: 'a sender with no message: verified_idle',
    side: 'sender',
    start: { received: 7, sent: 7 },
    move: () => undefined,
    verify: 'verified_idle',
    watchMs: 250,
  },
  {
    name: 'a sender with an old queue that does not grow and nothing sent: verified_idle',
    side: 'sender',
    start: { received: 9, sent: 4, queued: 5 },
    move: () => undefined,
    verify: 'verified_idle',
    watchMs: 250,
  },
  {
    name: 'a sender whose queue had grown before the change and drains after it: ok',
    side: 'sender',
    start: { received: 9, sent: 4, queued: 5 },
    move: (one, reading) => {
      if (reading > 1 && one.queued > 0) sendOne(one);
    },
    verify: 'ok',
    watchMs: 250,
  },
  {
    name: 'a listener that is not probed and receives: ok',
    side: 'listener',
    move: (one) => void one.received++,
    verify: 'ok',
    watchMs: 250,
  },
  {
    name: 'a new error on a sender: failed at once, also while messages are sent',
    side: 'sender',
    move: (one, reading) => {
      one.received++;
      one.sent++;
      if (reading === 2) one.error++;
    },
    verify: 'failed',
    watchMs: 5_000,
    readings: 2,
  },
];

/** Moves the counters of one connector at each reading of the watch, and at no other time. */
export function watchTraffic(
  fake: FakePluginEngine,
  [channel, connector]: [number, number],
  one: WatchCase,
) {
  const target = fake.channels[channel]?.connectors[connector];
  if (target === undefined) throw new Error('no such connector');
  Object.assign(target, one.start);
  let watching = false;
  let readings = 0;
  fake.fault = (_method, path) => {
    if (watching && path === '/api/channels/statuses') one.move(target, ++readings);
    return undefined;
  };
  const wrap = (real: InstallJournals) =>
    ({
      list: () => real.list(),
      read: (id: string) => real.read(id),
      remove: (id: string) => real.remove(id),
      write: (journal: InstallJournal) => {
        watching = journal.step === 'verify';
        return real.write(journal);
      },
    }) as unknown as InstallJournals;
  return { wrap, readings: () => readings };
}
