# @fivo/engine-connector

Connector to integration engines, Mirth Connect first. In M1 it holds a Mirth Connect 4.5.2
REST client, the engine probe and the response contract. Design:
`docs/design/m1-engine-probe.md`.

## The probe

```
pnpm --filter @fivo/engine-connector probe -- --phase a|b --target <https url> \
  --fingerprint <sha256 colon hex> --server-id <uuid> --out <folder>
```

- **Credentials** come only from the environment variables `MIRTH_TEST_USER` and
  `MIRTH_TEST_PASSWORD`. There is no flag, file or default for them. They are sent once, in
  the login call, and never written to a file, an error or the console.
- **Certificate pinning.** Every connection is refused unless the server certificate's
  SHA-256 fingerprint equals `--fingerprint`. The check runs in the TLS handshake, before
  the request, the credentials or the session cookie are written (`src/pin.ts`).
- **Server id.** After login the probe reads `/api/server/id` and stops if it differs from
  `--server-id`.
- **Allow-list.** Mirth 4.5.2 without the paid role extension cannot restrict an account, so
  the probe restricts itself: every request is checked against the list of its phase before
  a connection is opened (`src/allowlist.ts`). Method, path and query must match exactly.
- **Shapes, not values.** For each call the probe writes `<out>/<call>.json` with the status
  code, the media type, timings and the shape of the answer: field names and types, every
  value replaced by a fixed fake (`"string"`, `0`, `0.5`, `false`). Field names that look
  like data are written as `<key>`. `<out>/summary.md` lists the calls and what was seen,
  built only from counts, booleans and values checked against fixed lists.
- It always logs out, and phase B always removes its channel, also when a step fails.

### Phase A allow-list (read-only, whole engine)

| Entry              | Method | Path                     | Query                  |
| ------------------ | ------ | ------------------------ | ---------------------- |
| login              | POST   | /api/users/\_login       |                        |
| logout             | POST   | /api/users/\_logout      |                        |
| server-id          | GET    | /api/server/id           |                        |
| server-version     | GET    | /api/server/version      |                        |
| server-about       | GET    | /api/server/about        |                        |
| system-info        | GET    | /api/system/info         |                        |
| system-stats       | GET    | /api/system/stats        |                        |
| channel-statuses   | GET    | /api/channels/statuses   | includeUndeployed=true |
| channel-statistics | GET    | /api/channels/statistics | includeUndeployed=true |

Any request that carries a channel id is refused in phase A.

### Phase B allow-list (the probe channel only)

`{channelId}` is the id the probe generated for its own channel in this run. Any other id in
a path, a query or a body is refused.

| Entry                       | Method | Path                                 | Query                                    |
| --------------------------- | ------ | ------------------------------------ | ---------------------------------------- |
| login                       | POST   | /api/users/\_login                   |                                          |
| logout                      | POST   | /api/users/\_logout                  |                                          |
| server-id                   | GET    | /api/server/id                       |                                          |
| channel-ids-and-names       | GET    | /api/channels/idsAndNames            |                                          |
| create-channel              | POST   | /api/channels                        |                                          |
| deploy-channel              | POST   | /api/channels/{channelId}/\_deploy   | returnErrors=true                        |
| pause-channel               | POST   | /api/channels/{channelId}/\_pause    | returnErrors=true                        |
| resume-channel              | POST   | /api/channels/{channelId}/\_resume   | returnErrors=true                        |
| stop-channel                | POST   | /api/channels/{channelId}/\_stop     | returnErrors=true                        |
| start-channel               | POST   | /api/channels/{channelId}/\_start    | returnErrors=true                        |
| undeploy-channel            | POST   | /api/channels/{channelId}/\_undeploy | returnErrors=true                        |
| channel-status              | GET    | /api/channels/{channelId}/status     |                                          |
| send-message                | POST   | /api/channels/{channelId}/messages   |                                          |
| send-message-to-destination | POST   | /api/channels/{channelId}/messages   | destinationMetaDataId=1                  |
| message-search              | GET    | /api/channels/{channelId}/messages   | includeContent=false, offset=0, limit=20 |
| delete-channel              | DELETE | /api/channels/{channelId}            |                                          |

`channel-ids-and-names` is used to refuse the run if a channel with the probe channel's name
already exists, and to confirm the channel is gone at the end. The names stay in memory.

The probe channel: a JavaScript Reader source that polls once a day and returns nothing, one
JavaScript Writer destination that does nothing, no network connectors
(`src/probe-channel.ts`). Three fixed made-up text messages go through it.

## Session pool and runtime allow-list (M4)

The gateway uses `SessionPool` and `EngineSession` (`src/session.ts`): one kept session
per engine.

- Logs in on first use and reuses the cookie (login is the slow call).
- One login at a time: calls that arrive during a login wait for it.
- After each login it reads `/api/server/id` and stops if it is not the expected id.
- On 401 it logs in once and sends the call once more. A 401 means the engine did not run
  the call, so this is safe for controls too; nothing else is ever sent twice.
- After a refused login it waits before the next one: 5 s, doubling to 15 minutes, so a wrong
  password cannot lock the account. During the wait calls fail without touching the network.
- `SessionPool.close()` logs every session out.
- Certificate pinning is unchanged from M1 (`src/pin.ts`).

Every call passes `RuntimeAllowList` (`src/runtime-allowlist.ts`) before a connection is
opened. Method, path, query and body kind must match exactly; a channel id must be a UUID.

| Entry                                        | Method | Path                                | Query                  |
| -------------------------------------------- | ------ | ----------------------------------- | ---------------------- |
| login                                        | POST   | /api/users/_login                   |                        |
| logout                                       | POST   | /api/users/_logout                  |                        |
| server-id                                    | GET    | /api/server/id                      |                        |
| server-version                               | GET    | /api/server/version                 |                        |
| system-stats                                 | GET    | /api/system/stats                   |                        |
| channel-statuses                             | GET    | /api/channels/statuses              | includeUndeployed=true |
| channel-statistics                           | GET    | /api/channels/statistics            | includeUndeployed=true |
| channel-status                               | GET    | /api/channels/{channelId}/status    |                        |
| start, stop, pause, resume, deploy, undeploy | POST   | /api/channels/{channelId}/_<action> | returnErrors=true      |

Redeploy is `_deploy` on a deployed channel. There is no entry for messages, or for
creating, changing or deleting a channel.

## Tests

`pnpm test` runs the unit tests against a fake Mirth on a local HTTPS port, with a throwaway
self-signed certificate made in the test. Nothing in the tests connects anywhere else.

## Contract

`src/contract.ts` holds Zod schemas for the Mirth 4.5.2 answers Fivo relies on: channel
statuses, channel statistics, a single channel status, the message search (connector messages
with their status), server id and version, and system stats. `normalizeMirthList` and
`mirthList` handle Mirth's list forms (an empty list is `null`, a one-item list is the bare
item). `test/contract.test.ts` parses every recorded answer in `test/fixtures/mirth-4.5.2/`
through them. The tests run on recorded shapes, never on a live engine.

## Fixtures

- `test/fixtures/mirth-4.5.2/`: shape files from the run against the test Mirth. The contract
  tests use these. Report: `docs/probe/m1-mirth-4.5.2.md`.
- `test/fixtures/mirth-4.5.2-dev/`: shape files from the local factory container, kept for
  the empty-engine form and for comparison.

See the README in each folder.

## Reading channel code

`@fivo/engine-connector/code` (M35 O2, `openspec/changes/topology-script-reader`) holds the token reader that the hub's change
check uses, and `readCodeUses`: a channel's scripts, steps, templates and global scripts in, the databases, tables, web
addresses, files, mail servers, sockets and channels they use out. It is pure and has no Node module. Every result goes
through `checkedResult` (`src/code/result.ts`), the one place that says which strings may leave;
`test/code-leak.test.ts` lists them per fixture.
A script is "no use" only when all its classes and methods are known; `src/code/classes.ts` lists those
that reach nothing. Add a class there only when none of its methods can send, read or open anything.
