# Channel definition fixture, Mirth 4.5.2 (made up)

SYNTHETIC, NOT RECORDED. Built by hand for M20 U3a (`read.channel_definition`) in the shape
Mirth 4.5.2 answers `GET /api/channels/{channelId}` with `Accept: application/json` (the
backup's call): the `channel` object, the `@version` and `@class` keys of XStream's JSON form,
and the connector property names of Mirth 4.5.2's own connectors. The shape follows the
synthetic channel answer already in `../reads-4.5.2/synthetic.json`.

- `channel.json`: the engine's answer. Source: HTTP Listener with basic authentication.
  Destinations: one of each core dispatcher (TCP, HTTP, Database, File (SFTP), SMTP, Web
  Service, DICOM, Document, JMS, JavaScript, Channel Writer).
- `receivers.json`: the `properties` of each other core receiver (TCP, Database, File, Web
  Service, DICOM, JMS, JavaScript, Channel Reader), by `@class`. The tests put each one in
  place of the source's properties.

All names, hosts and values are made up (`*.example.test`). Every value of the form
`fake-pass-N` is a planted fake secret: the tests check that none of them reaches the read's
answer, a log line or the frame sent to the hub. The inbound templates are fake sample text
(`FAKE-SAMPLE`), never a message. No PHI, no message content, no real channel.
