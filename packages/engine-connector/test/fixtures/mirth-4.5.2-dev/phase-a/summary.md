# Probe summary: phase A

- Target: https://127.0.0.1:8443
- Pinned certificate SHA-256: 1D:9A:F4:19:32:C6:E4:4B:77:64:27:A5:36:43:39:26:E5:E5:98:A3:D6:EC:9F:4F:02:4D:0C:E4:CE:BE:2F:E6
- Expected server id: 5a2bc657-415e-4860-a143-fa6134cc0552
- Result: completed

## Calls

| #   | Call | Method | Path | Status | Connect ms | Response ms |
| --- | ---- | ------ | ---- | ------ | ---------- | ----------- |
| 1 | a01-login | POST | /api/users/_login | 200 | 11.1 | 268.1 |
| 2 | a02-server-id | GET | /api/server/id | 200 | 4.2 | 2.9 |
| 3 | a03-server-version | GET | /api/server/version | 200 | 3 | 2.2 |
| 4 | a04-server-about | GET | /api/server/about | 200 | 3.1 | 4 |
| 5 | a05-system-info | GET | /api/system/info | 200 | 3.3 | 3.1 |
| 6 | a06-system-stats | GET | /api/system/stats | 200 | 4.7 | 3.6 |
| 7 | a07-channel-statuses | GET | /api/channels/statuses | 200 | 2.9 | 5.1 |
| 8 | a08-channel-statistics | GET | /api/channels/statistics | 200 | 2.9 | 2.9 |
| 9 | a09-logout | POST | /api/users/_logout | 204 | 4 | 3.4 |

## Observations and quirks

- login status: SUCCESS
- server version: 4.5.2
- channel statuses returned: 0
- channel statistics returned: 0
- JSON lists: an empty list is written as null and a one-item list as the bare item, not an array
