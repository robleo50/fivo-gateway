# Probe summary: phase B

- Target: https://<test engine>:8443
- Pinned certificate SHA-256: FC:21:DC:47:FB:5C:53:88:01:B5:58:4E:15:84:9D:73:E8:C6:D5:D8:B4:A1:6F:3E:4F:D7:A0:C5:24:3D:44:E1
- Expected server id: <the test engine's server id>
- Result: completed

## Calls

| #   | Call | Method | Path | Status | Connect ms | Response ms |
| --- | ---- | ------ | ---- | ------ | ---------- | ----------- |
| 1 | b01-login | POST | /api/users/_login | 200 | 11.6 | 517.8 |
| 2 | b02-server-id | GET | /api/server/id | 200 | 4.7 | 1.6 |
| 3 | b03-channel-ids-before | GET | /api/channels/idsAndNames | 200 | 4 | 3 |
| 4 | b04-create-channel | POST | /api/channels | 200 | 4.6 | 37.2 |
| 5 | b05-deploy | POST | /api/channels/{channelId}/_deploy | 204 | 4.3 | 167 |
| 6 | b06-status-after-deploy | GET | /api/channels/{channelId}/status | 200 | 7.2 | 17.5 |
| 7 | b07-pause | POST | /api/channels/{channelId}/_pause | 204 | 4.7 | 469.4 |
| 8 | b08-status-after-pause | GET | /api/channels/{channelId}/status | 200 | 4.8 | 10.3 |
| 9 | b09-resume | POST | /api/channels/{channelId}/_resume | 204 | 5.2 | 4.1 |
| 10 | b10-status-after-resume | GET | /api/channels/{channelId}/status | 200 | 4 | 9.2 |
| 11 | b11-stop | POST | /api/channels/{channelId}/_stop | 204 | 4.2 | 482.6 |
| 12 | b12-status-after-stop | GET | /api/channels/{channelId}/status | 200 | 4.5 | 9.1 |
| 13 | b13-start | POST | /api/channels/{channelId}/_start | 204 | 4.7 | 7.7 |
| 14 | b14-status-after-start | GET | /api/channels/{channelId}/status | 200 | 4 | 6.9 |
| 15 | b15-redeploy | POST | /api/channels/{channelId}/_deploy | 204 | 4.6 | 574.5 |
| 16 | b16-status-after-redeploy | GET | /api/channels/{channelId}/status | 200 | 4.7 | 8.2 |
| 17 | b17-send-message-1 | POST | /api/channels/{channelId}/messages | 201 | 4.4 | 40.4 |
| 18 | b18-send-message-2 | POST | /api/channels/{channelId}/messages | 201 | 5 | 24.9 |
| 19 | b19-send-message-3 | POST | /api/channels/{channelId}/messages | 201 | 4.6 | 11.1 |
| 20 | b20-message-search | GET | /api/channels/{channelId}/messages | 200 | 4.4 | 41.6 |
| 21 | b21-undeploy | POST | /api/channels/{channelId}/_undeploy | 204 | 4.9 | 343.2 |
| 22 | b22-status-after-undeploy | GET | /api/channels/{channelId}/status | 404 | 4.7 | 3 |
| 23 | b23-delete-channel | DELETE | /api/channels/{channelId} | 204 | 4 | 120.7 |
| 24 | b24-channel-ids-after | GET | /api/channels/idsAndNames | 200 | 4.3 | 9.9 |
| 25 | b25-logout | POST | /api/users/_logout | 204 | 5.5 | 5 |

## Observations and quirks

- login status: SUCCESS
- create-channel: body sent as XML (Mirth export format); answers {"boolean":true}
- state after deploy: STARTED (status reads: 1)
- state after pause: PAUSED (status reads: 1)
- state after resume: STARTED (status reads: 1)
- state after stop: STOPPED (status reads: 1)
- state after start: STARTED (status reads: 1)
- state after redeploy: STARTED (status reads: 1)
- message search (content excluded): 3 messages returned
- connector messages per message, newest first: 2, 2, 1 (message 1 was sent without destinationMetaDataId, messages 2 and 3 with destinationMetaDataId=1)
- connector statuses present: yes (5 of 5 connector messages; values seen: SENT, TRANSFORMED)
- metadata map present: field in 5 of 5 connector messages, filled (not null) in 0
- message content present although excluded: no
- status after undeploy: HTTP 404
- probe channel removed: its id is no longer listed
