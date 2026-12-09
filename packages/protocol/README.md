# @fivo/protocol

Wire contracts shared by the api, the worker, the gateway and the web app, as Zod schemas.

- `@fivo/protocol`: the health contract, the gateway messages, canonical JSON and credential
  sealing. Safe to use in a browser.
- `@fivo/protocol/signing`: Ed25519 signing and verification with `node:crypto`. Node only.

## Gateway messages

One envelope on the WebSocket and on the long-poll fallback (`src/messages.ts`):

```
{ v: 1, type, id, ts, payload }
```

`ts` and every other time are epoch milliseconds. `parseEnvelope` refuses an unknown major
version with a clear error (`unsupported_version`), an unknown type and any payload that
does not match its schema (payloads are strict: extra fields are refused).

| Type        | From    | Payload                                                                                                           |
| ----------- | ------- | ----------------------------------------------------------------------------------------------------------------- |
| `hello`     | hub     | `nonce`, `server_time`. The first message on every connection.                                                    |
| `proof`     | gateway | `nonce`, `signature` (the nonce signed with the client certificate's key), `gateway_id`, `version`                |
| `config`    | hub     | Signed: `{ body, sig }`. Body: `org_id`, `gateway_id`, `seq`, `issued_at`, `heartbeat_interval_s`, `engines[]`    |
| `snapshot`  | gateway | `engine_id`, `seq`, `taken_at`, `engine` (health), `channels[]` or `null` if the engine never answered            |
| `delta`     | gateway | `engine_id`, `seq`, `taken_at`, `changed[]`, `removed[]`, optional `engine`                                       |
| `command`   | hub     | Signed: `{ body, sig }`. Body: `id`, `org_id`, `gateway_id`, `engine_id`, `tool`, `args`, `issued_at`, `deadline` |
| `progress`  | gateway | `command_id`, `engine_id`, `state`, `attempt`, `at`                                                               |
| `result`    | gateway | `command_id`, `status` (`ok`, `refused`, `failed`, `timeout`, `cancelled`), `reason`, `final_state`, `data`, `at` |
| `cancel`    | hub     | `command_id`                                                                                                      |
| `heartbeat` | both    | The hub's carries `server_time`                                                                                   |
| `error`     | both    | `code`, `message`, optional `engine_id`. `sequence_gap` from the hub asks for a snapshot.                         |

An engine in the config: `engine_id`, `base_url` (`https://host[:port]` only), `fingerprint`
(SHA-256 of the engine's certificate), `server_id`, `poll_interval_s` (default 60),
`controls_enabled` (default **false**), `credentials` (sealed, or `null`).

The HTTPS routes next to the WebSocket have schemas here too: `enrollRequestSchema` and
`enrollResponseSchema` (`POST /gateway/enroll`), `renewRequestSchema` and
`renewResponseSchema` (`POST /gateway/renew`), `pollRequestSchema`, `pollResponseSchema` and
`sendRequestSchema` (`POST /gateway/poll`, `POST /gateway/send`).

## Canonical JSON

`canonicalJson(value)` writes RFC 8785 (JCS): keys sorted by UTF-16 code unit, numbers and
strings as ECMAScript writes them, no white space. It refuses what JSON cannot carry
(`undefined`, non-finite numbers, bigint, class instances, lone surrogates) instead of
dropping it.

## Signing

`signBody(context, body, privateKey)` gives `{ body, sig }`; `openSigned(context, payload,
publicKey)` returns the body only if the signature holds. The signature is Ed25519 over
`<context>\n<canonical JSON of body>`, with the context `fivo.command.v1` or
`fivo.config.v1`, so a signed config cannot be passed off as a command. Verify the body as it
arrived, then parse it with its schema. The gateway pins the public key at enrollment as 32
raw bytes in base64url (`exportSigningPublicKey`, `importSigningPublicKey`).

`proofBytes(nonce)` is what a gateway signs with its certificate key (ECDSA P-256, SHA-256)
to prove possession.

## Sealing

`sealCredentials(recipientPublicKey, binding, { username, password })` and
`openCredentials(recipientPrivateKey, binding, sealed)` use HPKE (RFC 9180) base mode:
DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, through `@hpke/core` on WebCrypto, so
the same code runs in the browser and in Node. `binding` is `{ orgId, gatewayId, engineId }`;
it goes into the HPKE `info` and the associated data, so a sealed blob opens only for that
engine of that gateway. A sealed value is `{ enc, ct }` in base64url. Fivo stores and relays
only that.
