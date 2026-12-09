# Shape files: Mirth Connect 4.5.2, test Mirth

**From the run against the test Mirth (`fivo-test-mirth`), 2026-12-06, probe at `c115da1`.**

These are the fixtures for the connector contract tests (`test/contract.test.ts`). They were
copied unchanged from the probe's output folder. The report is `docs/probe/m1-mirth-4.5.2.md`.

- `phase-a/`: the read-only calls. The engine had one channel, so the channel status and
  statistics answers are the one-item form (a bare item, not an array).
- `phase-b/`: the probe channel calls, from create to delete.
- Each `<call>.json` holds the status code, media type, timings and the shape of the answer.
  Every value is a fixed fake of the same type (`"string"`, `0`, `0.5`, `false`): no value
  from the engine is in these files. An array holds one entry per distinct shape, not one per
  item.
- `summary.md` in each folder lists the calls with status and timing, and what was seen. It
  names the target address, certificate fingerprint and server id of the test Mirth, the same
  ones as in `docs/design/m1-engine-probe.md`.

Do not edit these files by hand. A new probe run gets a new folder.
