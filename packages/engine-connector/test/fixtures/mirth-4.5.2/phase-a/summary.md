# Probe summary: phase A

- Target: https://<test engine>:8443
- Pinned certificate SHA-256: FC:21:DC:47:FB:5C:53:88:01:B5:58:4E:15:84:9D:73:E8:C6:D5:D8:B4:A1:6F:3E:4F:D7:A0:C5:24:3D:44:E1
- Expected server id: <the test engine's server id>
- Result: completed

## Calls

| #   | Call | Method | Path | Status | Connect ms | Response ms |
| --- | ---- | ------ | ---- | ------ | ---------- | ----------- |
| 1 | a01-login | POST | /api/users/_login | 200 | 13.5 | 520 |
| 2 | a02-server-id | GET | /api/server/id | 200 | 7.5 | 1.7 |
| 3 | a03-server-version | GET | /api/server/version | 200 | 4.5 | 1.5 |
| 4 | a04-server-about | GET | /api/server/about | 200 | 5.1 | 10.2 |
| 5 | a05-system-info | GET | /api/system/info | 200 | 4 | 3.5 |
| 6 | a06-system-stats | GET | /api/system/stats | 200 | 4.2 | 72 |
| 7 | a07-channel-statuses | GET | /api/channels/statuses | 200 | 6.1 | 24.9 |
| 8 | a08-channel-statistics | GET | /api/channels/statistics | 200 | 4.1 | 3.6 |
| 9 | a09-logout | POST | /api/users/_logout | 204 | 4 | 3.5 |

## Observations and quirks

- login status: SUCCESS
- server version: 4.5.2
- channel statuses returned: 1
- channel statistics returned: 1
- JSON lists: an empty list is written as null and a one-item list as the bare item, not an array
