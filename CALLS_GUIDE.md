# Secure Shell Calling & Meetings (Prototype)

This upgrade adds browser-based one-to-one voice/video calls, group meetings, and screen sharing.

## What is included

- **Voice call:** open a teammate conversation and press **Voice**.
- **Video call:** open a teammate conversation and press **Video**.
- **Incoming-call prompt:** signed-in users receive an in-app prompt while the app tab is open.
- **Group meeting:** press **New meeting**, select up to three teammates, and start the meeting. Four people total (including the creator) is the current prototype limit.
- **Controls:** mute/unmute, camera on/off, screen share/stop share, and end call.
- **Signalling:** authenticated WebSocket messages (offer, answer, ICE candidate) are relayed only between accepted members of the same organization.
- **Persistence:** call sessions and membership invitations are stored in SQLite. Live WebSocket room state is in process memory.

## How media works

The browser uses native WebRTC (`RTCPeerConnection`, `getUserMedia`, and `getDisplayMedia`). The current implementation is a peer-to-peer mesh: each participant negotiates a direct connection with every other participant. WebRTC uses DTLS-SRTP to encrypt media in transit. This app does not yet bind the WebRTC DTLS peer identity to the messaging public-key fingerprint, so it is not an independently verified media-E2EE implementation. Do not make production security claims based on this prototype.

A public STUN server is configured by default to help devices discover direct network paths. STUN is not a media relay. Some mobile-carrier NATs, symmetric NATs, enterprise firewalls, or restrictive VPNs will block direct paths. In that case, configure a TURN relay.

## Optional TURN configuration

Set these environment variables in the same terminal before starting the Python server:

```powershell
$env:SSC_TURN_URLS = "turn:turn.example.com:3478,turns:turn.example.com:5349"
$env:SSC_TURN_USERNAME = "your-turn-username"
$env:SSC_TURN_CREDENTIAL = "your-turn-credential"
$env:SSC_ICE_TRANSPORT_POLICY = "all"
```

After setting the variables, restart the server. The authenticated `/api/calls/config` endpoint returns the configured ICE servers to signed-in users. Static TURN credentials are suitable only for a controlled demo; production should issue short-lived TURN credentials from the backend. If TURN is configured and you need to force relay-only paths (for example, to avoid direct peer address exposure), set `SSC_ICE_TRANSPORT_POLICY=relay`. Do not use relay mode without working TURN credentials.

## Run the app

Use the same SQLite database as your current workspace. From the project root, enter the application directory, select your database, and start Uvicorn:

```powershell
cd .\SecureShellBusinessChat
$env:SSC_DATABASE = "$PWD\secure_shell_tailscale_test.db"
$env:SESSION_COOKIE_SECURE = "true"
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

In a second terminal, if Tailscale Serve is not already active:

```powershell
tailscale serve --bg 8000
```

Open the Tailscale HTTPS hostname on the laptop and mobile devices. Camera/microphone and screen capture require a secure browser context. Keep the laptop awake, online, and the Python server running.

## Important limits

- The browser tab must be open and the user must be signed in to receive call invitations; there is no push notification service.
- This is a single-worker prototype. Do not run multiple Uvicorn workers; the in-memory signalling hub is not shared across processes.
- Peer-to-peer mesh has a four-person cap and is not suitable for large meetings. A production group-call product should use a reviewed SFU architecture.
- Screen capture is browser/device dependent and is generally best supported on desktop Chrome/Edge.
- Calls are not recorded. No call media is stored in the SQLite database.
- Do not use this prototype for confidential business calls before independent security review and network testing.
