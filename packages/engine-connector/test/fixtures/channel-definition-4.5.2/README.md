# Channel definition fixture, Mirth 4.5.2 (recorded, made-up channels)

RECORDED on 2026-12-22 from one local, throwaway container of `nextgenhealthcare/connect:4.5.2`,
bound to 127.0.0.1 and removed after the recording. Every channel is made up: no real name, host,
credential or message. No other engine was contacted.

- `channel.json`: the engine's answer to `GET /api/channels/{id}` with `Accept: application/json`
  (the backup's call, and the call behind `read.channel_definition`). Source: HTTP Listener with
  basic authentication. Destinations: one of each core dispatcher (TCP, HTTP, Database, File
  (SFTP), SMTP, Web Service, DICOM, Document, JMS, JavaScript, Channel Writer).
- `receivers.json`: the `properties` the engine answered for each other core receiver (TCP,
  Database, File, Web Service, DICOM, JMS, JavaScript, Channel Reader), by `@class`. The tests put
  each one in place of the source's properties.
- `listener-auth.json`: the `pluginProperties` the engine answered for an HTTP Listener, once with
  each authentication type (None, Basic, Digest, JavaScript, Custom Java Class, OAuth 2.0 Token
  Verification), by type, every field set. Recorded on 2026-12-22 from a second throwaway
  container of the same image.
- `record.mjs`: records all three again. It refuses any address but `https://127.0.0.1:<port>`.

The times and user ids of `exportData` are left out, as in the other recordings. The channel id is the made-up one the
channel was created with. All hosts are made up (`*.example.test`). Every value of the form
`fake-pass-N` is a planted fake secret: the tests check that none of them reaches the read's
answer, a log line or the frame sent to the hub. The inbound templates are fake sample text
(`FAKE-SAMPLE`), never a message. No PHI, no message content, no real channel.

The hand-made fixture this replaced held two settings Mirth 4.5.2 does not have (`proxyPassword`
on the HTTP Sender, `canBatch` on the Channel Reader); the engine refuses them.

The first recording's input was the hand-made fixture's names and values laid over the full
connector settings of `../definition-xml-4.5.2`. To record again, give `record.mjs` this folder.

## The listener's authentication, and why the first recording said `credentialsMap`

The first recording held the listener's credentials under `credentialsMap`, and its Digest entry
had no `authType`. No class of the engine has a field of that name: in the engine's own
`httpauth-shared.jar` (4.5.2) Basic has `realm`, `credentials`, `isUseCredentialsVariable` and
`credentialsVariable`; Digest has those and `algorithms`, `qopModes` and `opaque`; Custom has
`authenticatorClass` and `properties`; JavaScript has `script`; OAuth 2.0 has `tokenLocation`,
`locationKey`, `verificationURL` and `connectorPluginProperties`; all have `authType`.

The name came from the hand-made fixture that `record.mjs` planted. The engine could not read
such an entry into its class, and it does not refuse it either: it keeps the entry as the text it
was given (its model has a class for that, `InvalidConnectorPluginProperties`) and answers it
back unchanged, with no line in its log. So the recording gave back what was planted, not a shape
the engine writes. Seen again on 2026-12-22 by planting the old entries once more.

An entry the engine did read is answered from its Java model: `authType`, the field of the parent
class, comes first whatever order was planted (the entries here were planted with it last), and
the fields come in the order of the class. `record.mjs` now refuses an authentication entry that
does not come back that way. `connectorPluginProperties` of OAuth 2.0 is not planted: it holds
entries of other plugins and a stock engine has none.

A real engine can still answer the unread shape (a channel imported from a hand-written file), so
the masking keeps both names (`credentials`, `credentialsMap`) and the editor says that such an
entry's type is not known instead of showing "None".

The planted secrets of these entries are the `fake-pass-N` values 31 to 40: passwords of Basic
and Digest, literals in the JavaScript check, every value of the Custom Java Class map (under a
name that sounds like a secret and under names that do not), and the user part and a query value
of the OAuth 2.0 verification address.
