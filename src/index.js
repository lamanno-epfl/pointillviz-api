// pointillviz-api: ratings and ORCID links for the PointillViz Tool Store.
//
// One Cloudflare Worker with a D1 database (binding DB). Every answer is JSON, except
// the redirects of a sign-in. The routes are listed in README.md.

import { HttpError, errorResponse, json } from "./http.js";
import { corsHeaders, preflight } from "./cors.js";
import { describeSession, exchangeCode, finishSignIn, requireSession, startSignIn } from "./auth.js";
import { deleteVote, listRatings, putVote, voterOf, votesOf } from "./votes.js";
import { linkOf, linkOrcid, listAuthors, unlinkOrcid } from "./links.js";
import { listStats } from "./stats.js";

/** GET /me: the signed-in account, its votes, and for a GitHub account its ORCID link. */
async function me(request, env) {
  const session = await requireSession(request, env);
  const body = {
    ...describeSession(session),
    expires: new Date(session.exp * 1000).toISOString(),
    votes: await votesOf(env, await voterOf(env, session)),
  };
  if (session.p === "github") body.orcid_link = await linkOf(env, session.id);
  return json(body, 200, { "Cache-Control": "no-store" });
}

/** GET /health: what is in place, without a word of any secret. */
async function health(env) {
  let database = false;
  try {
    await env.DB.prepare("SELECT COUNT(*) AS n FROM tallies").first();
    database = true;
  } catch {
    // no database bound, or its tables are not there yet
  }
  const has = (...names) => names.every((name) => typeof env[name] === "string" && env[name] !== "");
  const parts = {
    database,
    sessions: has("SESSION_KEY"),
    votes: has("VOTER_KEY"),
    github: has("GH_CLIENT_ID", "GH_CLIENT_SECRET"),
    orcid: has("ORCID_CLIENT_ID", "ORCID_CLIENT_SECRET"),
  };
  const ok = parts.database && parts.sessions && parts.votes && (parts.github || parts.orcid);
  return json({ ok, ...parts }, 200, { "Cache-Control": "no-store" });
}

// method + path -> handler(request, env, match, ctx)
const ROUTES = [
  ["GET", /^\/$/, () => json({ service: "pointillviz-api", docs: "https://github.com/lamanno-epfl/pointillviz-api" })],
  ["GET", /^\/health$/, (request, env) => health(env)],
  ["GET", /^\/ratings$/, (request, env) => listRatings(env)],
  ["GET", /^\/stats$/, (request, env, match, ctx) => listStats(env, ctx)],
  ["GET", /^\/authors$/, (request, env) => listAuthors(env)],
  ["GET", /^\/auth\/(github|orcid)\/start$/, (request, env, match) => startSignIn(request, env, match[1])],
  ["GET", /^\/auth\/(github|orcid)\/callback$/, (request, env, match) => finishSignIn(request, env, match[1])],
  ["POST", /^\/auth\/token$/, (request, env) => exchangeCode(request, env)],
  ["GET", /^\/me$/, (request, env) => me(request, env)],
  ["PUT", /^\/votes\/([^/]+)$/, async (request, env, match) => putVote(request, env, await requireSession(request, env), match[1])],
  ["DELETE", /^\/votes\/([^/]+)$/, async (request, env, match) => deleteVote(env, await requireSession(request, env), match[1])],
  ["PUT", /^\/link\/orcid$/, async (request, env) => linkOrcid(request, env, await requireSession(request, env))],
  ["DELETE", /^\/link\/orcid$/, async (request, env) => unlinkOrcid(env, await requireSession(request, env))],
];

async function route(request, env, ctx) {
  const { pathname } = new URL(request.url);
  if (request.method === "OPTIONS") return preflight(env, request);
  let pathKnown = false;
  for (const [method, pattern, handler] of ROUTES) {
    const match = pattern.exec(pathname);
    if (!match) continue;
    pathKnown = true;
    if (method === request.method) return handler(request, env, match, ctx);
  }
  if (pathKnown) throw new HttpError(405, "method_not_allowed", "This address does not take that method.");
  throw new HttpError(404, "not_found", "There is nothing at this address.");
}

export default {
  async fetch(request, env, ctx) {
    let response;
    try {
      response = await route(request, env, ctx);
    } catch (error) {
      if (!(error instanceof HttpError)) console.error(error);
      response = errorResponse(error instanceof HttpError ? error : new HttpError(500, "internal_error", "Something went wrong on our side."));
    }
    // Redirects go to the browser's address bar; everything else may be read by an allowed origin.
    if (response.status >= 300 && response.status < 400) return response;
    const headers = new Headers(response.headers);
    for (const [name, value] of Object.entries(corsHeaders(env, request))) {
      if (!headers.has(name)) headers.set(name, value);
    }
    return new Response(response.body, { status: response.status, headers });
  },
};
