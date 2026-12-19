# HIMEL TEMP PRO

Temporary email Chrome Extension (Manifest V3) by AL Samiul Himel.
Open the extension and a random temporary email address is generated instantly —
copy it, receive real mail and verification codes in the inbox, copy the code
with one click. No sign-up, no manual setup.

## Structure

- `extension/` — the Chrome extension source (popup, dashboard, inbox, history, options)
- `backend-worker/` — Cloudflare Worker + D1 backend (API + inbound email handler)
- `logo/` — app icon
- `HIMEL-TEMP-PRO-v2.zip` — packaged extension, `manifest.json` at ZIP root

## Backend

Real inbox delivery runs on the companion backend: Cloudflare Email Routing
delivers mail for the verified domain to the Worker in `backend-worker/`,
which stores messages in D1 and serves the extension API.
Set `DEFAULT_BACKEND_URL` in `extension/config.js` to the deployed backend URL
before packaging. No fake emails, no fake inbox messages, no provider secrets
in the extension.

## Privacy

Temporary addresses and their mail expire and are deleted automatically.
No personal information is sold or shared.
