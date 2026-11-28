// What the store shows and sorts by for each tool: its votes, a ranking score and its
// downloads.
//
// Downloads are GitHub's own counts. Every release of a tool in the registry carries the
// tool's bundle, and GitHub counts each download of it, from the store's website and
// from an install inside PointillViz alike. A tool's number is the sum over all its
// releases. The counts are read again when /stats is asked for and the last reading is
// more than an hour old; the answer that starts a reading still carries the last one.
//
// The ranking score is a Bayesian average:
//
//     score = (W * m + the sum of the tool's scores) / (W + the tool's votes)
//
// with m = 3, the middle of the scale, and W = 5: every tool starts as if it had five
// votes of 3, and moves towards its own mean as real votes come in. One 5 gives 3.33;
// fifteen votes with a mean of 4.9 give 4.4. The middle of the scale is used rather
// than the store's own mean because, in a store with few votes, that mean is nearly the
// mean of its most voted tool, which a single 5 would then outrank. A tool without
// votes has the score 0.

import { json } from "./http.js";

const DEFAULT_REPO = "lamanno-epfl/pointillviz-registry";
const REFRESH_MS = 60 * 60 * 1000;
// A reading that was started is not started again for five minutes, whatever became of it.
const RETRY_MS = 5 * 60 * 1000;
const PER_PAGE = 100;
const MAX_PAGES = 20;
const ROWS_PER_INSERT = 40;
const PRIOR_MEAN = 3;
const PRIOR_WEIGHT = 5;
const USER_AGENT = "pointillviz-api";
// A release's tag is "<tool id>-v<version>".
const TAG = /^([a-z][a-z0-9-]{1,48}[a-z0-9])-v\d+\.\d+\.\d+/;

const round = (value, digits) => Math.round(value * 10 ** digits) / 10 ** digits;

async function releasesPage(env, page, asApp) {
  const base = String(env.GITHUB_API_BASE || "https://api.github.com").replace(/\/+$/, "");
  const headers = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": USER_AGENT };
  // The sign-in app's own credentials give these public reads the app's rate limit
  // rather than the one shared by the address the request leaves from.
  if (asApp) headers.Authorization = `Basic ${btoa(`${env.GH_CLIENT_ID}:${env.GH_CLIENT_SECRET}`)}`;
  return fetch(`${base}/repos/${env.REGISTRY_REPO || DEFAULT_REPO}/releases?per_page=${PER_PAGE}&page=${page}`, { headers });
}

/** Every tool's downloads, summed over its releases, as GitHub counts them now. */
export async function readDownloads(env) {
  let asApp = Boolean(env.GH_CLIENT_ID && env.GH_CLIENT_SECRET);
  const totals = new Map();
  for (let page = 1; page <= MAX_PAGES; page++) {
    let answered = await releasesPage(env, page, asApp);
    if (answered.status === 401 && asApp) {
      asApp = false;
      answered = await releasesPage(env, page, false);
    }
    if (!answered.ok) throw new Error(`GitHub answered ${answered.status} for the releases`);
    const releases = await answered.json();
    if (!Array.isArray(releases)) throw new Error("GitHub did not list the releases");
    for (const release of releases) {
      const match = TAG.exec((release && release.tag_name) || "");
      if (!match || release.draft) continue;
      let count = 0;
      for (const asset of release.assets || []) {
        if (asset && typeof asset.name === "string" && asset.name.endsWith(".pvtool") && Number.isSafeInteger(asset.download_count)) {
          count += asset.download_count;
        }
      }
      totals.set(match[1], (totals.get(match[1]) || 0) + count);
    }
    if (releases.length < PER_PAGE) break;
  }
  return totals;
}

const setFact = (env, name, value) =>
  env.DB.prepare("INSERT INTO facts (name, value) VALUES (?1, ?2) ON CONFLICT (name) DO UPDATE SET value = excluded.value").bind(name, value);

/** Read the downloads from GitHub and replace the kept ones with them. */
export async function refreshDownloads(env) {
  const rows = [...(await readDownloads(env))];
  const statements = [env.DB.prepare("DELETE FROM downloads")];
  for (let start = 0; start < rows.length; start += ROWS_PER_INSERT) {
    const chunk = rows.slice(start, start + ROWS_PER_INSERT);
    statements.push(
      env.DB.prepare(`INSERT INTO downloads (tool, count) VALUES ${chunk.map((row, i) => `(?${2 * i + 1}, ?${2 * i + 2})`).join(", ")}`).bind(...chunk.flat()),
    );
  }
  statements.push(setFact(env, "downloads_at", new Date().toISOString()));
  await env.DB.batch(statements);
  return rows.length;
}

async function refreshWhenStale(env, facts, now) {
  const read = Date.parse(facts.downloads_at || "") || 0;
  const tried = Date.parse(facts.downloads_tried_at || "") || 0;
  if (now - read < REFRESH_MS || now - tried < RETRY_MS) return;
  await setFact(env, "downloads_tried_at", new Date(now).toISOString()).run();
  try {
    await refreshDownloads(env);
  } catch (error) {
    // The counts read last stay in place.
    console.error(`The downloads were not read: ${String(error && error.message)}`);
  }
}

/** GET /stats: every tool that has votes or downloads. */
export async function listStats(env, ctx) {
  const [tallies, downloads, kept] = await env.DB.batch([
    env.DB.prepare("SELECT tool, n1, n2, n3, n4, n5 FROM tallies"),
    env.DB.prepare("SELECT tool, count FROM downloads"),
    env.DB.prepare("SELECT name, value FROM facts"),
  ]);
  const facts = Object.fromEntries(kept.results.map((row) => [row.name, row.value]));

  const rated = new Map();
  for (const row of tallies.results) {
    const counts = [row.n1, row.n2, row.n3, row.n4, row.n5].map((n) => Number(n) || 0);
    const votes = counts.reduce((sum, n) => sum + n, 0);
    if (!votes) continue;
    const points = counts.reduce((sum, n, i) => sum + n * (i + 1), 0);
    rated.set(row.tool, { counts, votes, points });
  }

  const tools = {};
  const entry = (tool) => (tools[tool] ??= { votes: 0, mean: null, counts: [0, 0, 0, 0, 0], score: 0, downloads: 0 });
  for (const [tool, { counts, votes, points }] of rated) {
    Object.assign(entry(tool), {
      votes,
      mean: round(points / votes, 2),
      counts,
      score: round((PRIOR_WEIGHT * PRIOR_MEAN + points) / (PRIOR_WEIGHT + votes), 4),
    });
  }
  for (const row of downloads.results) entry(row.tool).downloads = Number(row.count) || 0;

  const refreshing = refreshWhenStale(env, facts, Date.now());
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(refreshing);
  else await refreshing;

  return json(
    { tools, prior: { mean: PRIOR_MEAN, weight: PRIOR_WEIGHT }, downloads_at: facts.downloads_at || null },
    200,
    { "Cache-Control": "public, max-age=60" },
  );
}
