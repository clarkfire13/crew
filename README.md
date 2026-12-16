# Fire District 13 Crew

The app for Clark County Fire District 13: the drill tracker and the probationary task book.

- The app: https://crew.clarkfire13.org (GitHub Pages, from this repository)
- The API: `fd13-worker.js` (Cloudflare Worker `fd13-api`, deployed by Workers Builds from `workers/api/`)
- The database: Cloudflare D1 `fd13`
- Sign-in: the shared ncems-id sign-in (app key `fd13`)

Read `CLAUDE.md` before you change anything. Run `node tests/run.mjs` before every push.
