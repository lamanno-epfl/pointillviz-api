// Votes: one score from 1 to 5 per account and tool, and the totals the store shows.
//
// A vote row names its voter only as HMAC-SHA256(VOTER_KEY, "<provider>:<account id>"),
// so the table holds no account id and no login. `tallies` keeps each tool's five
// counts, rewritten from the tool's votes in the same transaction as every change, so
// reading the ratings never counts the votes again. `throttle` counts an account's
// changes per day and refuses those over the limit.

import { HttpError, json, readJsonObject, requireConfig } from "./http.js";
import { hmacHex } from "./tokens.js";
import { requireTool } from "./registry.js";

const DEFAULT_DAILY_CHANGES = 60;

function summarise(counts) {
  const votes = counts.reduce((sum, n) => sum + n, 0);
  const points = counts.reduce((sum, n, i) => sum + n * (i + 1), 0);
  return { counts, votes, mean: votes ? Math.round((points / votes) * 100) / 100 : null };
}

const countsOf = (row) => [row.n1, row.n2, row.n3, row.n4, row.n5].map((n) => Number(n) || 0);

/** GET /ratings: every tool that has votes. */
export async function listRatings(env) {
  const { results } = await env.DB.prepare("SELECT tool, n1, n2, n3, n4, n5 FROM tallies").all();
  const tools = {};
  for (const row of results) {
    const rating = summarise(countsOf(row));
    if (rating.votes) tools[row.tool] = rating;
  }
  return json({ tools }, 200, { "Cache-Control": "public, max-age=60" });
}

async function ratingOf(env, tool) {
  const row = await env.DB.prepare("SELECT n1, n2, n3, n4, n5 FROM tallies WHERE tool = ?1").bind(tool).first();
  return summarise(row ? countsOf(row) : [0, 0, 0, 0, 0]);
}

export async function voterOf(env, session) {
  requireConfig(env, ["VOTER_KEY"]);
  return hmacHex(env.VOTER_KEY, `${session.p}:${session.id}`);
}

/** The votes of one voter, as {tool: score}. */
export async function votesOf(env, voter) {
  const { results } = await env.DB.prepare("SELECT tool, score FROM votes WHERE voter = ?1").bind(voter).all();
  return Object.fromEntries(results.map((row) => [row.tool, row.score]));
}

const today = () => new Date().toISOString().slice(0, 10);

function dailyLimit(env) {
  const limit = Number.parseInt(env.MAX_CHANGES_PER_DAY, 10);
  return Number.isInteger(limit) && limit > 0 ? limit : DEFAULT_DAILY_CHANGES;
}

async function requireRoom(env, voter, day) {
  const row = await env.DB.prepare("SELECT changes FROM throttle WHERE voter = ?1 AND day = ?2").bind(voter, day).first();
  if (row && row.changes >= dailyLimit(env)) {
    throw new HttpError(429, "rate_limited", "Too many vote changes today. Try again tomorrow.");
  }
}

// The statements that go with every change: forget earlier days, count this change,
// and rewrite the tool's five counts from its votes.
function bookkeeping(env, voter, day, tool) {
  return {
    before: [
      env.DB.prepare("DELETE FROM throttle WHERE day < ?1").bind(day),
      env.DB.prepare(
        `INSERT INTO throttle (voter, day, changes) VALUES (?1, ?2, 1)
         ON CONFLICT (voter, day) DO UPDATE SET changes = changes + 1`,
      ).bind(voter, day),
    ],
    after: [
      env.DB.prepare(
        `INSERT INTO tallies (tool, n1, n2, n3, n4, n5)
         SELECT ?1, COALESCE(SUM(score = 1), 0), COALESCE(SUM(score = 2), 0), COALESCE(SUM(score = 3), 0),
                COALESCE(SUM(score = 4), 0), COALESCE(SUM(score = 5), 0)
         FROM votes WHERE tool = ?1
         ON CONFLICT (tool) DO UPDATE SET n1 = excluded.n1, n2 = excluded.n2, n3 = excluded.n3,
           n4 = excluded.n4, n5 = excluded.n5`,
      ).bind(tool),
    ],
  };
}

/** PUT /votes/<tool> {score}: cast the account's vote, or change it. */
export async function putVote(request, env, session, toolId) {
  const voter = await voterOf(env, session);
  const tool = await requireTool(env, toolId);
  const { score } = await readJsonObject(request);
  if (!Number.isInteger(score) || score < 1 || score > 5) {
    throw new HttpError(400, "bad_score", "The score must be a whole number from 1 to 5.");
  }
  const cast = await env.DB.prepare("SELECT score FROM votes WHERE tool = ?1 AND voter = ?2").bind(tool, voter).first();
  if (!cast || cast.score !== score) {
    const day = today();
    await requireRoom(env, voter, day);
    const { before, after } = bookkeeping(env, voter, day, tool);
    await env.DB.batch([
      ...before,
      env.DB.prepare(
        `INSERT INTO votes (tool, voter, score, provider, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (tool, voter) DO UPDATE SET score = excluded.score, updated_at = excluded.updated_at`,
      ).bind(tool, voter, score, session.p, new Date().toISOString()),
      ...after,
    ]);
  }
  return json({ tool, mine: score, ...(await ratingOf(env, tool)) }, 200, { "Cache-Control": "no-store" });
}

/** DELETE /votes/<tool>: take the account's vote back. */
export async function deleteVote(env, session, toolId) {
  const voter = await voterOf(env, session);
  const tool = await requireTool(env, toolId);
  const cast = await env.DB.prepare("SELECT score FROM votes WHERE tool = ?1 AND voter = ?2").bind(tool, voter).first();
  if (cast) {
    const day = today();
    await requireRoom(env, voter, day);
    const { before, after } = bookkeeping(env, voter, day, tool);
    await env.DB.batch([
      ...before,
      env.DB.prepare("DELETE FROM votes WHERE tool = ?1 AND voter = ?2").bind(tool, voter),
      ...after,
    ]);
  }
  return json({ tool, mine: null, ...(await ratingOf(env, tool)) }, 200, { "Cache-Control": "no-store" });
}
