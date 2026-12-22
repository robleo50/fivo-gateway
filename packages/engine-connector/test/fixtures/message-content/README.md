# Message content fixtures, Mirth 4.0.1 and 4.5.2 (made up)

SYNTHETIC, NOT RECORDED, AND NOT FROM ANY ENGINE. Message content may not be read from any
engine for a test (M20 U7a), so these answers are written by hand in the JSON shapes Mirth's
REST API gives for:

- `GET /api/channels/{channelId}/messages/{messageId}` (getMessageContent), every connector;
- `GET /api/channels/{channelId}/messages/{messageId}/attachments?includeContent=false`;
- `GET /api/channels/{channelId}/messages/{messageId}/attachments/{attachmentId}`;
- `GET /api/channels/{channelId}/messages` with a content search key.

The paths and query keys are the same at both versions (MessageServletInterface at the 4.0.1
and 4.5.2 tags). The two files differ only in forms XStream's JSON writer uses for the same
data, so the reader is tested on both: 4.5.2 has every list as an array and maps as
`java.util.HashMap` (`{ entry: [...] }`); 4.0.1 has a one-item list as a bare item and maps as
`java.util.Collections$UnmodifiableMap` (`{ m: { entry } }`). Nothing else is claimed about
4.0.1. The HL7 text, ids, names and attachment bytes are invented; `FAKE-` marks every value.
