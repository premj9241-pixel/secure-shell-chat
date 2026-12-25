# Security notes for the project viva

## What the prototype protects
- Message content is encrypted in the sender's browser before the HTTP request is made.
- The database keeps message ciphertext, AES-GCM nonce, and RSA-OAEP-wrapped AES key copies for the two participants.
- Passwords are stored as Argon2id hashes, not plaintext.
- The application is invite-only and database queries scope colleagues and conversations to an organization.
- Session token values are random; only their SHA-256 hashes are stored in the session table.
- The browser private key is local to that browser profile and is not uploaded to the server.
- Voice/video uses browser WebRTC with DTLS-SRTP media transport encryption and authenticated WebSocket signalling. The server relays SDP/ICE signalling but does not act as a media server in this prototype.
- Group meetings use peer-to-peer mesh connections, limited to four participants total.

## What it does not guarantee
- Absolute or “full” security is not possible to promise.
- A compromised endpoint, keylogger, malicious extension, XSS, phishing, stolen unlocked device, or compromised participant can expose messages.
- Because the application serves the JavaScript that performs encryption, a fully compromised server could serve malicious JavaScript. Fingerprint checks do not fully solve software-delivery trust; production needs a stronger audited design and verifiable key directory.
- There is no multi-device key synchronization or secure recovery. Clearing browser storage can make prior messages unrecoverable.
- The demo can be run over localhost HTTP. LAN/public use must use properly configured HTTPS/TLS.
- WebRTC media identity is not yet cryptographically bound to the chat public-key fingerprints; do not claim independently verified media E2EE.
- The default STUN service and direct ICE candidates can reveal network address information to peers/STUN infrastructure. TURN can relay encrypted media, but static TURN credentials in environment variables are for demo use only.
- Calls can fail behind restrictive NAT/firewall/mobile carrier networks without TURN. Group mesh bandwidth grows quickly; four participants is a prototype limit.
- Screen sharing availability varies by browser/device and is most reliable on desktop browsers.
- Call signalling uses an in-process WebSocket room registry and requires a single Uvicorn worker; production needs a shared signalling service or SFU.
- Rate limiting is per process, not a shared distributed limit. This is not a hardened public-facing authentication service.

## Production changes required before business use
1. Independent threat model, cryptographic review, and penetration test.
2. Reviewed E2EE protocol implementation and authenticated identity/key verification.
3. HTTPS everywhere, secure proxy settings, managed secrets and encrypted backups.
4. Enterprise identity/MFA, email or domain verification, offboarding and key revocation.
5. Distributed rate limiting, monitoring, incident response, dependency patching, and security logging that never records plaintext.
6. Defined retention, legal/compliance, recovery, and disaster-restoration policies.
7. Production call architecture: short-lived TURN credentials or a reviewed SFU, media identity verification/E2EE design, shared signalling state, abuse controls, and call admission policies.
