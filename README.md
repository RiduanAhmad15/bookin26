# bookin26

Private trip bookings app for **bookin26.listedin.org** — hotels (Rooms), trains/transfers, a day-by-day Timeline, and automatic checks for missing transfers.
App Designer: MohdRiduan

## Privacy
This repo is public, so it holds **code only**. All bookings and screenshots live in the Cloudflare KV namespace `bookin26-kv`, readable only after login. Visitors who aren't logged in see "Nothing to see here ;)".

## One-time setup (Cloudflare dashboard → Workers → bookin26 → Settings → Variables and Secrets)
Add two **Secrets**:
- `ADMIN_EMAILS` — the two admin emails, comma-separated
- `SETUP_CODE` — any long code you choose (used only to set a password the first time, or after a reset)

The custom domain `bookin26.listedin.org` and the KV binding are set in `wrangler.toml` and apply on deploy.

## First login
1. Go to `https://bookin26.listedin.org/login`
2. Enter your email → you're asked for the setup code + a new password (min 10 chars)
3. ⚙︎ → **Import seed file** → pick `bookin26-seed.json` (kept private, never commit it)

## Admin features
- Edit / add / delete any stay or transfer, attach screenshots (resized on your phone before upload)
- "Still to sort out" list finds missing transfers between cities, missing nights, and pax mismatches; tap ＋ Add to fill one in
- Either admin can reset the other's password (⚙︎); they then set a new one with the setup code
- Export a JSON backup any time

## Security notes
PBKDF2-SHA256 (100k) password hashes, HttpOnly/Secure/SameSite=Strict `__Host-` cookie, login lockout after 6 failures (15 min), origin check on writes, nonce-based CSP, noindex, no-store.
