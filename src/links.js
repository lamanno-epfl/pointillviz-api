// The ORCID record an author shows beside their GitHub account.
//
// A link needs both proofs at once, from one browser: a GitHub session as the bearer
// and an ORCID session in the body. Neither account can be attached by someone who
// only holds the other, and no link is made by following a link someone else sent.

import { HttpError, json, readJsonObject, requireConfig } from "./http.js";
import { verifyToken } from "./tokens.js";

function requireGithub(session) {
  if (session.p !== "github") {
    throw new HttpError(403, "github_required", "Sign in with GitHub to link an ORCID record to it.");
  }
}

// A login belongs to one account at a time. When an account is seen under a login, a
// link still filed under that login for another account is out of date (that account was
// renamed): it loses the login, and is listed again once its account signs in.
const releaseLogin = (env, account) =>
  env.DB.prepare("UPDATE orcid_links SET github_login = '' WHERE github_id <> ?1 AND lower(github_login) = lower(?2)").bind(account.id, account.login);

/** PUT /link/orcid {orcid_token}: attach the ORCID record to the GitHub account. */
export async function linkOrcid(request, env, session) {
  requireGithub(session);
  requireConfig(env, ["SESSION_KEY"]);
  const body = await readJsonObject(request);
  const orcid = await verifyToken(env.SESSION_KEY, "session", body.orcid_token);
  if (!orcid || orcid.p !== "orcid") {
    throw new HttpError(400, "bad_orcid_token", "Sign in with ORCID first, then send that session as orcid_token.");
  }
  await env.DB.batch([
    releaseLogin(env, session),
    env.DB.prepare(
      `INSERT INTO orcid_links (github_id, github_login, orcid, name, linked_at) VALUES (?1, ?2, ?3, ?4, ?5)
       ON CONFLICT (github_id) DO UPDATE SET github_login = excluded.github_login, orcid = excluded.orcid,
         name = excluded.name, linked_at = excluded.linked_at`,
    ).bind(session.id, session.login, orcid.id, orcid.name ?? null, new Date().toISOString()),
  ]);
  return json({ orcid: orcid.id, name: orcid.name ?? null }, 200, { "Cache-Control": "no-store" });
}

/** DELETE /link/orcid: remove the GitHub account's link. */
export async function unlinkOrcid(env, session) {
  requireGithub(session);
  await env.DB.prepare("DELETE FROM orcid_links WHERE github_id = ?1").bind(session.id).run();
  return json({ orcid: null }, 200, { "Cache-Control": "no-store" });
}

/** The link of one GitHub account, or null. */
export async function linkOf(env, githubId) {
  const row = await env.DB.prepare("SELECT orcid, name FROM orcid_links WHERE github_id = ?1").bind(githubId).first();
  return row ? { orcid: row.orcid, name: row.name ?? null } : null;
}

/** A link is filed under the account's number; its login follows the account as it signs in. */
export async function followGithubLogin(env, account) {
  await env.DB.batch([
    releaseLogin(env, account),
    env.DB.prepare("UPDATE orcid_links SET github_login = ?2 WHERE github_id = ?1 AND github_login <> ?2").bind(account.id, account.login),
  ]);
}

/** GET /authors: every linked account, by lower-case GitHub login. */
export async function listAuthors(env) {
  const { results } = await env.DB.prepare("SELECT github_id, github_login, orcid, name FROM orcid_links WHERE github_login <> ''").all();
  const authors = {};
  for (const row of results) {
    authors[String(row.github_login).toLowerCase()] = { orcid: row.orcid, name: row.name ?? null, github_id: row.github_id };
  }
  return json({ authors }, 200, { "Cache-Control": "public, max-age=300" });
}
