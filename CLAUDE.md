# How this app is built (read this first)

This file is for any Claude that works on this repository, in any person's chat.
The full rules are in the handoff package: `00-START-HERE-how-we-build.md` and `design/DESIGN-LANGUAGE.md`.
These are the rules that you must never break.

## Security
1. This repository is public. Do not put passwords, keys, tokens or secrets in any file.
2. Do not put real people's names, emails, member numbers, attendance or certificates in any file. Names live in the database.
3. Every permission is checked in `fd13-worker.js`. The page only hides buttons.
4. Sign-in is the shared ncems-id sign-in (app key `fd13`). Do not change `signin/ncems-signin.js`. Do not build a sign-in.
5. A token proves who a person is. It does not make them a member. Find the person by the Microsoft id (`oid`).
6. Refuse tokens from a shared computer (`shared: true`) on every route except the attendance routes. Never accept one on an administrator route.
7. Take the name on a record from the token or the database. Never take it from the request body.
8. Nothing is deleted. A correction is a void with a reason. Every write adds a row to `audit_log`.
9. Allow CORS only for `https://crew.clarkfire13.org`.
10. If a change touches sign-in, data storage, secrets or anything public, stop. Check it twice. Tell the person what could go wrong, in plain words.

## Shipping
1. Run `node tests/run.mjs` (the Worker), `node tests/drills.mjs` (the drill rules), `node tests/taskbook.mjs` (the task book rules), `node tests/schedule.mjs` (the schedule feed), `node tests/messages.mjs` (messages and notifications), `node tests/shifts.mjs` (open shifts and the month) and `node tests/page.mjs` (the real page in a headless browser; needs puppeteer-core and Chrome) before every push. All tests must pass.
2. Add a test for each new rule. Write it as a sentence. Include the hostile cases: wrong person, wrong role, another person's record, a replayed request, two taps at once.
3. Increase `VERSION` in `fd13-worker.js` and in `index.html` for each release.
4. A push to `main` updates the live app (GitHub Pages) and the live Worker (Cloudflare Workers Builds).
5. Add a row to the security register (`FD13_App_Security.md`, in Derek's Operations folder) for each release. If you cannot reach that folder, put a `Security:` paragraph in the commit message instead (what changed for sign-in, data, permissions or public pages, or "no security change"). Derek copies it to the register.
6. GitHub runs every test again after each push (`.github/workflows/tests.yml`). Check the result. A red X means the live app may be broken: fix it first.
7. Ask the person "Should I push this to GitHub?" and wait for a yes before every push. Never force-push. Never change `.github/`, `workers/api/wrangler.jsonc` or `signin/` without Derek.
8. Things that need Cloudflare (a new secret, a new storage bucket, a new binding, a cron change, the web address) go to Derek. Write him a short note that says exactly what is needed and why. Do not ask for Cloudflare access or a Cloudflare key.

## Design and words
1. Show a picture of each new screen and get a yes before you write its code.
2. Chief Andrus chose the colours and fonts: fire red `#a3161a` for the brand only; status colours green `#1f6f43`, amber `#8a5a00`, red `#c8372d`, grey `#e9ecf1`; Barlow Condensed for headings, Inter for text, IBM Plex Mono for IDs, hours and dates.
3. Write all text in Simplified Technical English. Use the terms in `WORDS.md`. Add a term to `WORDS.md` before you use it.

## Who decides
- Chief Andrus decides what the modules do.
- Derek Langdon decides how the app is built. Changes to Cloudflare settings, the sign-in (ncems-id) or the web address go through Derek.

## Task book catalog
- The task list lives in `taskbook-catalog.json` (Chief Andrus's content, prototype v18). The Worker carries a copy of it.
- After any change to `taskbook-catalog.json`, run `node tools/embed-catalog.mjs`, then the tests. A test fails if the two copies differ.
- Change the version text in the catalog's `source` line when the content changes, so books keep the version they were started on.
