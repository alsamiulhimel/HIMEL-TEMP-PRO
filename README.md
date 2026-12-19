# HIMEL TEMP PRO

![HIMEL TEMP PRO](promo-marquee-1400x560.png)

**Instant temporary email Chrome Extension** — open it and a disposable email address is generated for you. No sign-up, no setup. Real mail arrives in the inbox, and verification codes are detected and highlighted with one-click copy.

By **AL Samiul Himel** · https://alsamiulhimel.tech
**Website:** https://himeltemppro.xyz — use HIMEL TEMP PRO in your browser, no extension needed.

Official  temp-email  website:  https://himeltemppro.xyz.  Temp  email  addresses  now  work  on  @himeltemppro.xyz  as  well  as  @alsamiulhimel.tech.  Main  website:  https://alsamiulhimel.tech.

## Screenshots

| Popup | Dashboard | Inbox |
| --- | --- | --- |
| ![Popup](screenshot-popup-1280x800.png) | ![Dashboard](01-dashboard-dark.png) | ![Inbox](03-inbox-viewer-dark.png) |

## How it works

1. **Open the extension** — a random temporary address on the `alsamiulhimel.tech` domain is created automatically.
2. **Copy** the address with one click and use it anywhere you do not want to share your real email.
3. **Change** to get a brand-new address anytime, or create a **custom username**.
4. **Real incoming mail** arrives in the live inbox (powered by Cloudflare Email Routing + a Worker backend at `api.alsamiulhimel.tech`).
5. **Verification codes** (4, 5, 6 and 8 digits) are detected automatically and shown with a one-click **Copy OTP** button.
6. Addresses **expire automatically** (10 minutes to 24 hours, your choice) and their mail is deleted.

## Features

- Instant random temporary email, zero setup
- One-click Copy, Change, Refresh and Delete
- Multiple inboxes, favorites, labels and history
- Custom username and expiration choices
- Smart verification-code (OTP) detection
- Sanitized email viewer — scripts and trackers blocked
- Countdown and lifetime progress for every address
- New-mail and code notifications
- QR code sharing, keyboard shortcuts, quick access
- Beautiful dark and light themes

## Install

- Chrome Web Store: submitted for review (publisher: AL Samiul Himel)
- Manual: download `HIMEL-TEMP-PRO.zip`, unzip, open `chrome://extensions`, enable Developer mode, choose **Load unpacked** and select the folder.

## Backend

The backend is a Cloudflare Worker + D1 database (`worker.js`, `schema.sql` in this repo). Inbound mail is received through Cloudflare Email Routing catch-all on `alsamiulhimel.tech` and stored only until the mailbox expires. Provider secrets stay server-side; the extension contains no keys.

- API: https://api.alsamiulhimel.tech
- Privacy policy: https://api.alsamiulhimel.tech/privacy

## Privacy

No account, no tracking, no ads, no data selling. Temporary addresses and their messages are deleted automatically after expiry. HIMEL TEMP PRO is not affiliated with Google or Gmail.

## Contact

admin@alsamiulhimel.tech · https://alsamiulhimel.tech
