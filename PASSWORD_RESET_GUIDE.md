# Secure Shell password-reset upgrade

This patch adds a Forgot password flow to the existing Secure Shell Business Chat calls-enabled prototype.

## What it does

- Adds **Forgot password?** to the sign-in page.
- Issues a random, one-time reset code that expires after 10 minutes.
- Stores only a SHA-256 hash of the reset code in SQLite.
- Limits reset requests and incorrect code attempts.
- Enforces the existing 12-character password minimum and hashes the new password with Argon2id.
- Invalidates all active login sessions after a successful reset.
- Does **not** change `users.public_key_json` or delete browser IndexedDB keys.

## Important: password recovery is not encryption-key recovery

This changes only the account's sign-in password. It cannot restore a private encryption key missing from a browser profile or another device. The user's original browser profile and its IndexedDB key must be preserved to read previous encrypted messages. Do not clear browser storage or regenerate keys as part of a password reset.

## Demo delivery mode

For the academic prototype, when `APP_ENV` is not `production` and SMTP is not configured, the code is printed in the terminal running Uvicorn, for example:

`[DEVELOPMENT PASSWORD RESET] One-time code for user@example.com: ...`

The browser receives only a generic response; the reset code is not returned by the API. This console fallback is for a supervised classroom demonstration only. Do not use it for real business accounts or a public production deployment.

## Real email delivery (optional)

Set these environment variables in the server process:

- `SSC_SMTP_HOST`
- `SSC_SMTP_PORT` (default `587`)
- `SSC_SMTP_USERNAME`
- `SSC_SMTP_PASSWORD`
- `SSC_SMTP_FROM`
- `SSC_SMTP_STARTTLS=true` (default) or `SSC_SMTP_USE_SSL=true` for an SSL SMTP endpoint

When SMTP is configured, the one-time code is sent to the registered email address. Use an SMTP app password or provider-issued credential; do not commit credentials into source files.

In production, do not enable `SSC_PASSWORD_RESET_CONSOLE`. If running with `APP_ENV=production`, configure SMTP or reset requests will not deliver a code.

## Database behaviour

On normal application startup, the existing SQLite database receives a non-destructive `CREATE TABLE IF NOT EXISTS password_reset_tokens` schema addition. Existing users, messages, sessions, public keys, and call records are not dropped. Old sessions are deleted only for the account whose password was successfully reset.

## Test

From the project folder, run:

`python -m pytest -q`

The added tests cover reset-code issuance, password change, one-time use, session invalidation, and preservation of the registered public encryption key.

This remains an academic prototype. The reset-request rate limiter is in-memory and per process; a production system needs shared rate limiting, verified email ownership, operational monitoring, and a security review.
