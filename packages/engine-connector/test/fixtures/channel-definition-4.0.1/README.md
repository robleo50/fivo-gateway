# Channel definition fixture, Mirth 4.0.1 (made up, derived from 4.5.2)

SYNTHETIC, NOT RECORDED, AND NOT FROM A 4.0.1 ENGINE. No recording from a Mirth 4.0.1 engine
exists and none may be made (the only 4.0.1 engine Fivo knows of is a customer's live engine).
This fixture is `../channel-definition-4.5.2` with every `@version` value changed from `4.5.2`
to `4.0.1`, and nothing else.

## Why nothing else changed

Only a difference shown by Mirth Connect's public notes may be applied. The notes read on
2026-12-20 (US Eastern) were:

- 4.3.0 Upgrade Guide, NextGen Healthcare connect wiki
  (https://github.com/nextgenhealthcare/connect/wiki/4.3.0---Upgrade-Guide) and the 4.3.0
  upgrade notes in the NextGen Knowledge Center: a channel whose port held a string variable
  broke the "ports in use" list, and the port property was changed to a string. That is the
  ports-in-use answer (`GET /api/channels/portsInUse`), not the channel definition: a listener's
  `port` is a string in the channel's own properties in both versions (the 4.5.2 fixture already
  holds `"port": "8081"`). Not applied.
- 4.4.1 What's New (https://github.com/nextgenhealthcare/connect/wiki/4.4.1---What%27s-New):
  XStream moved from a deny-list to an allow-list of types. It changes which classes the
  engine will read, not the form of a channel of core types. Not applied.
- 4.5.0 What's New (https://github.com/nextgenhealthcare/connect/wiki/4.5.0---What%27s-New):
  the Web Service Sender's "Generate Envelope" no longer uses the SoapUI library. A client
  behaviour, not a stored property. Not applied.
- 4.0.0 upgrade notes (NextGen Knowledge Center): the Database Reader's generated XML keeps
  the case of the query's column names. That is message content the reader makes, not the
  channel definition. Not applied.

No public note read here shows a change between 4.0.1 and 4.5.2 in the channel's stored form
or in `GET /api/channels/{channelId}`. The 4.1.0 and 4.2.0 notes could not be read in this
session; a difference found there later is added to this fixture with its source.

Every `fake-pass-N` value is a planted fake secret, as in the 4.5.2 fixture. Supported engine
versions are unchanged (D-156: 4.0.1 joins only after tests and Rob's say-so).
