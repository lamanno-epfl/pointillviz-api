# pointillviz-api

Ratings and ORCID links for the [PointillViz Tool Store](https://store.pointillviz.com): one
[Cloudflare Worker](https://developers.cloudflare.com/workers/) and its
[D1](https://developers.cloudflare.com/d1/) database.

- Anyone can give a tool a score from 1 to 5, signed in with GitHub or ORCID: one vote per account
  and tool, which the account can change or take back.
- A tool's author can link an ORCID record to their GitHub account, and the store shows it beside
  their tools.
- The store sorts its tools by a ranking score, by the number of votes and by downloads.

Nobody makes a PointillViz account. The Worker has no runtime dependencies: plain JavaScript on
WebCrypto, `fetch` and the D1 binding.

## Addresses

Every answer is JSON; an error is `{"error": "<code>", "message": "<sentence>"}`.

| | | |
|---|---|---|
| `GET /stats` | public | `{"tools": {"<tool id>": {"votes", "mean", "counts", "score", "downloads"}}, "prior", "downloads_at"}`, for every tool that has votes or downloads (below) |
| `GET /ratings` | public | `{"tools": {"<tool id>": {"counts": [n1, n2, n3, n4, n5], "votes": n, "mean": 4.25}}}`, for every tool that has votes |
| `GET /authors` | public | `{"authors": {"<github login, lower case>": {"orcid": "0000-…", "name": "…", "github_id": "…"}}}` |
| `GET /health` | public | which parts are in place: `{"ok", "database", "sessions", "votes", "github", "orcid"}` |
| `GET /auth/github/start`, `GET /auth/orcid/start` | browser | step 1 of a sign-in (below) |
| `GET /auth/github/callback`, `GET /auth/orcid/callback` | browser | step 2: where the provider sends the browser back |
| `POST /auth/token` | | step 3: `{"code", "verifier"}` becomes `{"token", "expires", "session"}` |
| `GET /me` | session | the account, its votes `{"<tool id>": score}`, and for a GitHub account its `orcid_link` |
| `PUT /votes/<tool id>` | session | `{"score": 1…5}` casts or changes the vote; answers the tool's new totals and `mine` |
| `DELETE /votes/<tool id>` | session | takes the vote back; answers the tool's new totals |
| `PUT /link/orcid` | GitHub session | `{"orcid_token": "<an ORCID session>"}` links that record to the GitHub account |
| `DELETE /link/orcid` | GitHub session | removes the link |

A session is sent as `Authorization: Bearer <token>`. A tool id must be one the
[registry](https://github.com/lamanno-epfl/pointillviz-registry) lists.

## Ranking and downloads

`score` is a Bayesian average: `(5 × 3 + the sum of the tool's scores) / (5 + its votes)`. Every
tool starts as if it had five votes of 3, the middle of the scale, and moves towards its own mean
as votes come in: one 5 gives 3.33, fifteen votes with a mean of 4.9 give 4.4. A tool without
votes has the score 0. `prior` says the two numbers used.

`downloads` is GitHub's own count of how often a tool's bundles were downloaded, summed over every
release of the tool in the registry: downloads from the store's website and installs inside
PointillViz alike. It counts downloads, not people. The counts are read from GitHub when `/stats`
is asked for and the last reading is more than an hour old (`downloads_at`); a tool the answer
leaves out has no votes and no downloads.

## Signing in

There are no cookies. A sign-in is three steps, and only the browser that started it can finish it:

```js
// 1. Make a verifier, keep it, and send its SHA-256 as the challenge.
const base64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
sessionStorage.setItem("pv_verifier", verifier);
const challenge = base64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
location.href = `${API}/auth/github/start?return=${encodeURIComponent(location.href)}&challenge=${challenge}`;

// 2. The provider sends the browser back to the page, with #pv_code=<code> (or #pv_error=<reason>).

// 3. The code and the verifier become a session token.
const code = new URLSearchParams(location.hash.slice(1)).get("pv_code");
const { token } = await (await fetch(`${API}/auth/token`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ code, verifier: sessionStorage.getItem("pv_verifier") }),
})).json();
```

`return` must be a page of an allowed origin. `#pv_error` is `denied` (the person said no),
`provider_error` or `exchange_failed`. A code lasts two minutes and a session thirty days.

To link an ORCID record, the page signs in with both providers and sends the ORCID session in the
body of `PUT /link/orcid`, with the GitHub session as the bearer. Both proofs come from one
browser, so a link cannot be made by following an address someone else prepared.

A link belongs to the GitHub account's number (`github_id`), not to its login. `/authors` lists it
under the login the account had when it last signed in; once another account is seen under that
login, the link is left out until its own account signs in again.

## What is stored

| Table | Holds |
|---|---|
| `votes` | the tool id, the score, `github` or `orcid`, the time, and the voter as HMAC-SHA256 of `<provider>:<account id>` under a secret key |
| `tallies` | each tool's count of votes at every score |
| `throttle` | how many times a (hashed) voter changed votes today; deleted the day after |
| `orcid_links` | the GitHub account's number and login, the ORCID iD, the record's public name, the time |
| `downloads` | each tool's download count, as last read from GitHub |
| `facts` | when the downloads were last read |

- No account id, login, name or e-mail address is stored with a vote, and no IP address anywhere.
- The provider's access token is used once, to read who signed in, and is not kept. GitHub is asked
  for no scope (public profile only), ORCID for `/authenticate` (the iD and the public name).
- Everything in `orcid_links` is shown in the store, and the account that made a link removes it
  with `DELETE /link/orcid`.
- An account changes its votes at most 60 times a day.

## Configuration

Variables, in `wrangler.toml`:

| | |
|---|---|
| `ALLOWED_ORIGINS` | the origins that may call the service and that a sign-in may return to, separated by commas or spaces |
| `GH_CLIENT_ID` | the client id of a GitHub OAuth app whose callback is `https://<this Worker>/auth/github/callback` |
| `ORCID_CLIENT_ID` | the client id of an ORCID API client whose redirect URI is `https://<this Worker>/auth/orcid/callback` |

Secrets, never in this repository:

| | |
|---|---|
| `GH_CLIENT_SECRET`, `ORCID_CLIENT_SECRET` | the two apps' client secrets |
| `SESSION_KEY` | signs sessions; replacing it signs everyone out |
| `VOTER_KEY` | hashes voters. It must stay the same for as long as the database lives: under another key nobody could change the vote they cast before |

Optional variables: `MAX_CHANGES_PER_DAY` (default 60), `REGISTRY_INDEX_URL`, `REGISTRY_REPO`
(the repository whose releases carry the tools' bundles), `ORCID_BASE`
(`https://sandbox.orcid.org` for ORCID's sandbox), `GITHUB_OAUTH_BASE`, `GITHUB_API_BASE`, and
`DEV=1`, which also allows any port of `http://localhost` and `http://127.0.0.1`.

## Develop and test

Node 22.12 or later.

```sh
npm ci
npm test            # the Worker in Node and in workerd, against mock providers; the deploy script
npm run check       # builds the bundle without uploading it
cp .dev.vars.example .dev.vars && npx wrangler d1 migrations apply pointillviz --local && npm run dev
```

The tests need no Cloudflare account. `test/node.test.js` calls the Worker's handler in Node with a
stand-in for D1; `test/workerd.test.js` runs the same checks in workerd, on Miniflare's D1.

## Deploy

`.github/workflows/deploy.yml` tests every push, and deploys a push to `main` with
`scripts/deploy.mjs`: it finds the D1 database `pointillviz` or creates it (in the EU
jurisdiction), applies the migrations, deploys the Worker with its secrets, and asks `/health`.
`SESSION_KEY` and `VOTER_KEY` are made at random the first time and never replaced.

The workflow reads four repository secrets: `CLOUDFLARE_API_TOKEN` (made from "Edit Cloudflare
Workers", with **D1: Edit** added), `CLOUDFLARE_ACCOUNT_ID`, `GH_CLIENT_SECRET` and
`ORCID_CLIENT_SECRET`.
