# Secure Shell Business Chat

A business-only encrypted messaging prototype based on the submitted **Secure Shell Chatting** synopsis. It follows the report's Python, SQLite, web UI, registration/authentication, encryption, and client-server approach, and makes the intended audience an organization workspace rather than a public chat service.

## What is implemented

- Organization bootstrap and administrator account.
- Invite-only employee registration. Invite codes are single-use and expire.
- Organization-scoped direct messages. A user can only see colleagues in the same organization.
- Password hashing with Argon2id.
- Revocable server-side sessions with an HttpOnly, SameSite=Strict cookie.
- Client-side end-to-end encryption: each message uses AES-256-GCM; the random content key is wrapped for both sender and recipient with RSA-OAEP-3072 / SHA-256.
- The server persists ciphertext, nonce, and wrapped content keys, not message plaintext or private keys.
- Private RSA keys are re-imported as non-extractable Web Crypto keys and stored in the browser's IndexedDB.
- Administrator-created invitation codes, security headers, same-origin checks, and a small per-process login-attempt limiter.
- Public-key fingerprint display to support manual verification out of band.
- One-to-one voice and video calls, incoming-call prompts, mute/camera controls, and call termination.
- Group video meetings for up to four participants total (a small peer-to-peer WebRTC mesh).
- Browser screen sharing on supported desktop browsers.
- Authenticated WebSocket signalling; call invitation and participant metadata is stored in SQLite.

## Important security boundary

**No application can promise “full security,” and this academic prototype has not been independently audited. Do not use it for real company secrets or deploy it directly to the public internet.** End-to-end encryption reduces what the server can read, but does not protect a compromised endpoint, malicious browser extension, key substitution by a compromised server, phishing, screenshots, or a malicious participant. The public-key fingerprint should be compared using a separate trusted channel. For production, obtain a security review and use a vetted, reviewed messaging protocol/library rather than treating this academic implementation as a finished commercial product.

Important calling limitations: voice/video uses browser-native WebRTC with peer-to-peer mesh connections, limited to four participants total. The signalling channel is authenticated WebSocket; media uses WebRTC DTLS-SRTP transport encryption. The prototype does not bind the WebRTC peer identity cryptographically to the messaging public-key fingerprint, so do not describe calls as independently verified end-to-end encrypted media. A public STUN service is used by default; restrictive NATs/firewalls may require a TURN relay. Direct ICE candidates can reveal network-address information to call participants/STUN infrastructure. Group mesh bandwidth grows with participant count. Screen capture availability varies by browser/device, and mobile screen sharing may not be supported.

Other limitations: no group text channels, attachments, multi-device key sync, offline delivery guarantees, administrator key recovery, email ownership verification, centralized rate limiting, key rotation, key transparency, or automated security monitoring. If browser storage is cleared or the original browser profile is lost, old messages cannot be decrypted in this version. Call signalling state is held in memory and the app must run as a single Uvicorn worker for this prototype. The initial deployment is for localhost/Tailscale demonstration only.

## Requirements

- Python 3.11+ recommended
- A current Chrome, Edge, or Firefox browser
- Python packages in `requirements.txt`

## Run on your laptop (Windows PowerShell)

1. Extract the project folder, then open PowerShell in that folder.
2. Create and activate a virtual environment:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   ```

3. Create your company's organization and the first administrator:

   ```powershell
   python app.py bootstrap --org "Acme Business" --admin admin@acme.example
   ```

   Enter a password of at least 12 characters twice. Use a real work email address for your project demo if required by your instructor.

4. Start the development server:

   ```powershell
   python app.py run
   ```

5. Open <http://127.0.0.1:8000> in a current browser and sign in as the administrator.
6. Click **Invite teammate**, generate a code, and share it with a second test user through a separate channel. Use a different browser profile (or a second computer on the same LAN) for the recipient. Register with the code, then sign in once to initialize that browser's encryption key.
7. Select the teammate and exchange messages. The server database should contain Base64 ciphertext and encrypted key wraps rather than readable message text.

If you need another computer on the same trusted LAN, run `python app.py run --host 0.0.0.0 --port 8000`, then browse to the host laptop's LAN IP from the second machine. This is an unencrypted HTTP demonstration and should only be used on a trusted isolated lab network; use HTTPS before any real deployment.

## Linux/macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py bootstrap --org "Acme Business" --admin admin@acme.example
python app.py run
```

## Configuration

Environment variables:

- `APP_ENV=development` (default) or `production`.
- `SESSION_COOKIE_SECURE=true` for HTTPS deployments. It must be true behind a correctly configured HTTPS reverse proxy.
- `SESSION_HOURS=12` for session lifetime.
- `SSC_DATABASE=/absolute/path/to/database.db` for the SQLite database path.
- `SSC_TURN_URLS=turn:turn.example.com:3478,turns:turn.example.com:5349` (optional) for a TURN relay. Use a TURN provider or coturn deployment with credentials; static shared credentials are demo-only.
- `SSC_TURN_USERNAME` and `SSC_TURN_CREDENTIAL` (optional) provide the TURN credentials exposed to authenticated call participants.
- `SSC_ICE_TRANSPORT_POLICY=all` (default) or `relay`. Use `relay` only after TURN is configured; it prevents peer-to-peer host/srflx ICE paths and forces media through the TURN relay.

Production hosting also needs TLS, secure reverse-proxy configuration, backups with encryption and access controls, monitoring, a shared rate limiter, email verification, account lifecycle controls, key verification/transparency, dependency scanning, tested recovery/retention policies, and an independent penetration test. Do not set `APP_ENV=production` until HTTPS and the deployment configuration have been set up.

## Architecture overview

1. An administrator creates a company workspace and issues an invitation code.
2. An employee redeems the one-time code and creates a password.
3. The browser generates an RSA-3072 key pair. The public key is registered with the server; the private key is kept in the browser's local IndexedDB.
4. When a message is sent, the browser encrypts its contents with a fresh AES-256-GCM content key. It RSA-OAEP-wraps that content key separately for sender and recipient.
5. The server stores and routes ciphertext. The recipient unwraps the content key and decrypts locally.

```text
Sender browser                              Recipient browser
  plaintext                                      private key
      |                                             ^
  AES-256-GCM                                      |
      |                                      RSA-OAEP unwrap
  ciphertext + nonce                              |
  + wrapped content keys ---- server ---- ciphertext + recipient wrap
        (server has no private keys and no plaintext path)
```

## Voice, video, meetings, and screen sharing

- Open a one-to-one conversation and use **Voice** or **Video** to call that teammate.
- The recipient must be signed in to the same organization in this browser origin to receive the in-app incoming-call prompt.
- Use **New meeting** to invite up to three other members (four participants including the creator).
- During a call, toggle microphone/camera, share a screen on supported desktop browsers, or end the call.
- `getUserMedia()` and `getDisplayMedia()` require a secure browser context. Use the Tailscale Serve HTTPS hostname or localhost; do not use a plain LAN HTTP address for camera/microphone testing.
- The default STUN server helps discover direct network paths. Some mobile carriers, enterprise firewalls, symmetric NATs, or VPN policies will require TURN. If the call connects but media does not, configure TURN using the environment variables above.
- Calls are peer-to-peer mesh, not an SFU conference service. Four participants is a prototype cap; this is not a scalable production meeting architecture. For production group meetings, use a reviewed media service such as an SFU and configure key/identity verification deliberately.

The app should run with a **single Uvicorn worker** in this prototype because WebSocket signalling uses an in-process room registry. A multi-worker or multi-server deployment needs a shared signalling layer (for example, Redis or a dedicated media/signalling service).

## Test checklist for the presentation

- Correct password logs in; incorrect password fails.
- A member cannot create an invitation; only the administrator can.
- An invite works once and is rejected when reused or expired.
- Two users in one organization can exchange messages.
- A user cannot address a message to a user in another organization.
- The message table stores ciphertext, not plaintext.
- Tampering with ciphertext causes AES-GCM authentication/decryption to fail.
- Logging out invalidates the server-side session.
- A contact key fingerprint can be compared outside the app.
- Two signed-in users can establish a one-to-one voice call over HTTPS.
- Two users can establish a one-to-one video call and toggle camera/microphone.
- A group meeting can be created with up to three invited teammates.
- Screen sharing works in a supported desktop browser.
- A restrictive network may need TURN configured; test both devices on separate networks.
- Clearing the browser key store demonstrates why key backup and recovery need a carefully designed production solution.

## Suggested extensions

For a stronger business product: a reviewed messaging protocol, audited identity-bound media E2EE, managed TURN credentials or a vetted SFU architecture, scalable multi-worker signalling, secure file transfer, enterprise SSO/MFA, device enrollment, administrator deprovisioning, signed key-change warnings, message retention controls, tamper-evident audit events that never include message bodies, key backup/recovery designed with explicit user consent, and professional cryptographic and penetration-test reviews.
