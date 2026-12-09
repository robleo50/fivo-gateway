# Shape files: Mirth Connect 4.5.2, local development container

**From the local factory container, not the test Mirth.**

These files were written by the probe (`pnpm --filter @fivo/engine-connector probe`) on
2026-12-06 against the throwaway `nextgenhealthcare/connect:4.5.2` container from
`docker-compose.dev.yml`, bound to 127.0.0.1, in its factory state (Derby database, no
channels, factory account). The container was removed after the run with
`docker compose down -v`.

- `phase-a/`: the read-only calls. The engine had no channels, so the channel status and
  statistics answers are the empty form (`{"list": null}`).
- `phase-b/`: the probe channel calls. The channel status shape is in the
  `status-after-*` files.
- Each `<call>.json` holds the status code, media type, timings and the shape of the answer.
  Every value is a fixed fake of the same type (`"string"`, `0`, `0.5`, `false`): no value
  from the engine is in these files.
- `summary.md` in each folder lists the calls with status and timing, and what was seen. The
  certificate fingerprint and server id in it belong to that throwaway container.

What these files are not: the probe report or the fixtures for the connector contract tests.
Those come from the run against the test Mirth (`docs/design/m1-engine-probe.md`) and go to
`test/fixtures/mirth-4.5.2/`. A factory container misses what a real install can show, so
treat anything here as a first look.

## Seen on this container (to confirm on the test Mirth)

- JSON lists: an empty list is `null`, a one-item list is the bare item, only two or more
  items are an array.
- `POST /api/channels/{id}/messages` without `destinationMetaDataId` processed the message
  at the source only (one connector message, no destination); with `destinationMetaDataId=1`
  the destination ran.
- Message search with `includeContent=false` carried a status on every connector message;
  the `metaDataMap` field was there but `null` every time.
- `GET /api/channels/{id}/status` answers 404 once the channel is undeployed.
- Control calls answer 204 with no body; the state had changed by the first status read.
- Every call needs the `X-Requested-With` header, also the API description
  (`/api/openapi.json`); without it the answer is 400.
