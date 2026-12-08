# Tether

A private messaging app for exactly two people — text, voice messages, and live voice calls. No accounts. Access is controlled by a secret room link.

## Run it locally

```bash
npm install
npm start
```

Then open `http://localhost:3000`, click **Create your private room**, and you'll get a link like `http://localhost:3000/r/abc123xyz`. Open that link in a second browser (or send it to the other person) to join.

## How it works

- **Every room link is unique.** Each "Create room" click generates a fresh 256-bit random ID (checked against existing rooms, so it can never repeat).
- **A link locks to two people.** The first two browsers to open it are permanently registered as the room's members (via a secret kept in each browser). Anyone else who gets the link is refused, even after you both disconnect.
- **Voice files are private.** They live outside the public folder and are only served to the two members.
- **Hardening included:** strict CSP and security headers, no referrer leakage, input validation, upload size/type limits, rate limiting, atomic file writes.
- **Live calls** use WebRTC (peer-to-peer audio); the server only relays the handshake.
- **End-to-end encrypted.** Text and voice messages are encrypted in the browser with AES-GCM 256 before they're ever sent. The key is generated when you create the room and lives only in the URL **after the `#`** — browsers never transmit the fragment of a URL to a server, so it never reaches Tether's backend (or any CDN/proxy logs). The server only ever stores and relays ciphertext it cannot read. Share the link exactly as given (including the `#…` part); if that part is stripped off, the other person's browser will say it can't decrypt.
- **Numeric 8-digit join code.** Besides the full link, the share screen shows an 8-digit numeric code. The other person types it under "join with a code" on the home page. The code is valid for 15 minutes and works once. In the browser it is stretched with PBKDF2 (300k rounds) into a lookup id plus a key that wraps the room key; the server only ever holds that wrapped blob and deletes it after one claim. Claims are rate limited.
- **WhatsApp-style theme.** Dark WhatsApp palette, green accents, and bubble shapes with timestamps.
- **Direct share.** The "Share link…" button uses the device's native share sheet (Messages, WhatsApp, AirDrop, etc.) where the browser supports it, falling back to copy-to-clipboard otherwise.

## Deploying (not Netlify or Vercel)

Netlify and Vercel can't host this (Vercel shows `500 FUNCTION_INVOCATION_FAILED`): it only runs static files and short-lived functions, and this app needs a server that stays running for WebSockets. Use one of:

- **Render**: use the included `render.yaml` (Blueprint), or New Web Service, build `npm install`, start `npm start`, and attach a persistent disk mounted at `/opt/render/project/src/data`.
- **Railway** or **Fly.io**: deploy the repo, add a volume mounted at the app's `data` folder.
- **Any VPS**: `npm install`, then `pm2 start server.js` behind HTTPS (Caddy or nginx).

HTTPS is required (browsers block the microphone without it); all of the above provide it.

## Honest limits

- **The 8-digit code is weaker than the link.** Only 10^8 codes exist, so someone who can see the server's pairing record during its 15-minute window (e.g. the host) could brute-force it offline and recover the room key. The full link (256-bit key) has no such limit. Use the code only when you can hand it over right away; use the link for anything sensitive.

- **Share the link privately and join quickly.** Whoever opens a new link first claims a seat, so send it over a private channel and both join soon after. Since the key rides in the link itself, anyone who intercepts the full link (not just the server) can read the room — the security model is "whoever has the link owns the conversation," same as it ever was, just now true of the server too.
- **Metadata isn't hidden.** The server can see message timestamps, sender identity (which of the two members sent it), and voice-message size/duration, even though it can't read content. Live calls' SDP/ICE signaling also passes through the server in the clear (standard for WebRTC — it's connection setup info, not audio).
- **No forward secrecy / key rotation.** One AES-GCM key is used for the whole life of a room. If that key ever leaks after the fact, past messages captured off the wire could theoretically be decrypted. Rotating keys mid-conversation isn't implemented.
- **No authenticity verification beyond "first two to the link."** There's no out-of-band way (like a safety-number check) to confirm you're really talking to the person you think you are — only that both members hold the same link.
- **No TURN server.** Calls can fail on strict mobile or corporate networks; add a TURN server to `RTC_CONFIG` in `public/app.js` if so.
- **Without a persistent disk,** most free hosts wipe history on redeploy.
