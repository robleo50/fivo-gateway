# Probe summary: phase B

- Target: https://127.0.0.1:8443
- Pinned certificate SHA-256: 1D:9A:F4:19:32:C6:E4:4B:77:64:27:A5:36:43:39:26:E5:E5:98:A3:D6:EC:9F:4F:02:4D:0C:E4:CE:BE:2F:E6
- Expected server id: 5a2bc657-415e-4860-a143-fa6134cc0552
- Result: completed

## Calls

| #   | Call | Method | Path | Status | Connect ms | Response ms |
| --- | ---- | ------ | ---- | ------ | ---------- | ----------- |
| 1 | b01-login | POST | /api/users/_login | 200 | 11.6 | 271.8 |
| 2 | b02-server-id | GET | /api/server/id | 200 | 4 | 2.7 |
| 3 | b03-channel-ids-before | GET | /api/channels/idsAndNames | 200 | 3.4 | 3.2 |
| 4 | b04-create-channel | POST | /api/channels | 200 | 3.3 | 40 |
| 5 | b05-deploy | POST | /api/channels/{channelId}/_deploy | 204 | 3.9 | 145.2 |
| 6 | b06-status-after-deploy | GET | /api/channels/{channelId}/status | 200 | 4.2 | 5.7 |
| 7 | b07-pause | POST | /api/channels/{channelId}/_pause | 204 | 3.4 | 485.1 |
| 8 | b08-status-after-pause | GET | /api/channels/{channelId}/status | 200 | 4 | 5.9 |
| 9 | b09-resume | POST | /api/channels/{channelId}/_resume | 204 | 3.2 | 3.4 |
| 10 | b10-status-after-resume | GET | /api/channels/{channelId}/status | 200 | 3.2 | 4.6 |
| 11 | b11-stop | POST | /api/channels/{channelId}/_stop | 204 | 3.8 | 488.3 |
| 12 | b12-status-after-stop | GET | /api/channels/{channelId}/status | 200 | 3.8 | 5.1 |
| 13 | b13-start | POST | /api/channels/{channelId}/_start | 204 | 3 | 4.1 |
| 14 | b14-status-after-start | GET | /api/channels/{channelId}/status | 200 | 2.9 | 3.8 |
| 15 | b15-redeploy | POST | /api/channels/{channelId}/_deploy | 204 | 2.7 | 508.9 |
| 16 | b16-status-after-redeploy | GET | /api/channels/{channelId}/status | 200 | 3.8 | 4.9 |
| 17 | b17-send-message-1 | POST | /api/channels/{channelId}/messages | 201 | 3.4 | 17.4 |
| 18 | b18-send-message-2 | POST | /api/channels/{channelId}/messages | 201 | 3.7 | 17.9 |
| 19 | b19-send-message-3 | POST | /api/channels/{channelId}/messages | 201 | 3.8 | 11.5 |
| 20 | b20-message-search | GET | /api/channels/{channelId}/messages | 200 | 3.7 | 15.3 |
| 21 | b21-undeploy | POST | /api/channels/{channelId}/_undeploy | 204 | 3.7 | 406.6 |
| 22 | b22-status-after-undeploy | GET | /api/channels/{channelId}/status | 404 | 3.9 | 2.9 |
| 23 | b23-delete-channel | DELETE | /api/channels/{channelId} | 204 | 3.4 | 117.7 |
| 24 | b24-channel-ids-after | GET | /api/channels/idsAndNames | 200 | 4.4 | 4.7 |
| 25 | b25-logout | POST | /api/users/_logout | 204 | 3.7 | 4.2 |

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
