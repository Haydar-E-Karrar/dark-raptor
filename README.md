# Dark Raptor

A self-contained OSINT & infrastructure link-analysis console. Installs as an app on your
phone, runs offline, encrypts everything behind your password. No server, no API keys,
nothing to attach.

## What it does

- **Link graph** — a Maltego-style canvas. Drop entities, run transforms, pivot, lay out, export PNG.
- **Infrastructure recon** — DNS, mail-spoofing posture (SPF/DKIM/DMARC), certificate-log
  subdomains (crt.sh), WHOIS/RDAP dates, IP/network info.
- **Image forensics** — EXIF + GPS, device, timestamps, edit history, error-level analysis,
  perceptual hashing to catch reused copies. All on-device.
- **Breach check** — HaveIBeenPwned k-anonymity (only a 5-char hash prefix ever leaves the phone).
- **Dork pack** — attack-surface Google/Bing/DDG/Yandex dorks for a domain you own, with hit tracking.
- **IOC extractor** — pull emails, IPs, domains, phones, hashes, CVEs out of any pasted text.
- **Phone analyzer** — offline country/carrier/line-type/format (strong on Pakistani numbers).
- **Timeline** — every dated finding on one view.
- **PDF report** — cover, executive summary, posture tables, forensics, graph. Print to PDF.

Scope: infrastructure and file-metadata transforms. It does not auto-profile a person from a
social link. Use it only on assets and people you are authorised to assess.

## Security

- AES-256-GCM vault, key derived with PBKDF2-SHA256 x600,000. Nothing is stored in clear.
- Everything lives in your browser's encrypted IndexedDB on the device. No cloud, no accounts.
- Optional: auto-lock on background, self-destruct after 10 wrong keys, encrypted vault backup.
- First launch sets your password. Lose it and the data is unrecoverable (that's the point).

## Deploy to GitHub Pages (private)

1. Create a **private** repo (e.g. `dark-raptor`). Private Pages needs GitHub Pro.
2. Upload every file in this folder, keeping the structure:
   `index.html  app.js  app.css  manifest.json  sw.js  icons/`
3. Repo **Settings → Pages → Build from branch → `main` / root → Save**.
4. Open the URL it gives you (`https://<you>.github.io/dark-raptor/`) on your Pixel 8.
5. Chrome menu → **Add to Home screen**. It installs as a full-screen app and works offline.

> HTTPS is required for the crypto and offline cache — GitHub Pages gives you that automatically.
> Keep the repo private so the code and manifest aren't publicly listed.

## Notes & honest limits

- Sites like Instagram, Facebook, Snapchat and LinkedIn block cross-origin reads, so no static
  app can pull their profile data directly. The dork pack opens searches for you to read.
- Metadata can be stripped or forged. "No GPS" or "no edits" is not proof of anything — the tool
  reports what's there, it doesn't certify authenticity.
- Transforms hit public endpoints (Cloudflare/Google DoH, crt.sh, rdap.org, archive.org,
  api.pwnedpasswords.com). If you're offline, the on-device tools (forensics, phone, extractor,
  graph) still work; the lookups won't.

## Files
- `index.html` — password gate, vault crypto, PWA loader, matrix splash
- `app.js` — all modules (built from `src/`)
- `app.css` — theme
- `sw.js` — offline service worker (same-origin only)
- `manifest.json`, `icons/` — install metadata
- `src/` — unbuilt source (not needed to run; concatenate into app.js to rebuild)
