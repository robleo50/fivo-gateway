# Channel definitions as XML and JSON, Mirth 4.5.2 (recorded, made-up channels)

RECORDED on 2026-12-21 from two local, throwaway containers of `nextgenhealthcare/connect:4.5.2`
(removed after the recording), one with default JVM options and one with
`VMOPTIONS=-Dfile.encoding=windows-1252`. Every channel is made up by `record.mjs`: no real name,
host, credential or message. No other engine was contacted.

For each of the 28 channels:

- `<name>.xml.gz`: the engine's answer to `GET /api/channels/{id}` with `Accept: application/xml`.
  The same bytes came from both containers.
- `<name>.json.gz`: its answer with `Accept: application/json`, from the default container. Absent
  where the engine answered 500 (`control-character`).
- `recording.json`: per container, the status, size and SHA-256 of both answers.

The files are gzip only to keep the folder small (one channel holds a 1 MB script).

What the channels cover: every source and destination connector type of a stock engine; no
destination, one and several; thin transformers; metadata columns none, one and five; filter rules
and transformer steps of every type with empty, single and several values; text cases (leading and
trailing spaces, tabs, CR LF, `<`, `&`, quotes, CDATA-like and DOCTYPE-like text, the words `true`,
`false` and `null`, numbers in many forms, U+201D, U+2013, emoji); one channel per character for the
windows-1252 fault; a 1 MB script; a control character.

Used by `test/definition-xml.test.ts`: the converted XML must equal the JSON byte for byte.

To record again: start the two containers bound to 127.0.0.1, then run `record.mjs` as its header
says. It refuses any address but `https://127.0.0.1:<port>` and takes the account from the
environment.
