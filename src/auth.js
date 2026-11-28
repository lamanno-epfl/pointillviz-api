// Sign-in with GitHub or ORCID, and the sessions that come out of it.
//
// A sign-in is three steps, none of which stores anything:
//
//   1. GET /auth/<provider>/start?return=<url>&challenge=<c>
//      The page that starts a sign-in makes a random verifier, keeps it, and sends its
//      SHA-256 as the challenge. The browser is sent to the provider with a signed
//      `state` that carries the return address and the challenge.
//   2. GET /auth/<provider>/callback
//      The provider sends the browser back with a code. It is exchanged for the
//      account's identity (the provider's access token is dropped right after), and the
//      browser returns to the page with `#pv_code=<code>`: a signed, two-minute proof
//      of that identity, still tied to the challenge. A refusal or a failure returns
//      `#pv_error=<reason>` instead.
//   3. POST /auth/token {code, verifier}
//      Only the browser that started the sign-in holds the verifier, so only it can
//      turn the code into a session token. A link that someone else started cannot
//      sign another person's browser in.
//
// A session is a signed token the page sends as `Authorization: Bearer <token>`.

import { HttpError, json, redirect, readJsonObject, requireConfig } from "./http.js";
import { allowedReturnUrl } from "./cors.js";
import { sha256Base64Url, signToken, verifyToken } from "./tokens.js";
import { followGithubLogin } from "./links.js";

const STATE_SECONDS = 10 * 60;
const CODE_SECONDS = 2 * 60;
const SESSION_SECONDS = 30 * 24 * 60 * 60;
const USER_AGENT = "pointillviz-api";
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

const base = (value, fallback) => String(value || fallback).replace(/\/+$/, "");

/** True for an ORCID iD in its printed form, check character included (ISO 7064 MOD 11-2). */
export function isOrcidId(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$/.test(value)) return false;
  const digits = value.replace(/-/g, "");
  let total = 0;
  for (let i = 0; i < 15; i++) total = (total + Number(digits[i])) * 2;
  const check = (12 - (total % 11)) % 11;
  return digits[15] === (check === 10 ? "X" : String(check));
}

const PROVIDERS = {
  github: {
    config: ["GH_CLIENT_ID", "GH_CLIENT_SECRET"],
    // No scope is asked for: the account's public profile is all that is read.
    authorizeUrl(env, redirectUri, state) {
      const query = new URLSearchParams({ client_id: env.GH_CLIENT_ID, redirect_uri: redirectUri, state });
      return `${base(env.GITHUB_OAUTH_BASE, "https://github.com")}/login/oauth/authorize?${query}`;
    },
    async identity(env, code, redirectUri) {
      const exchanged = await fetch(`${base(env.GITHUB_OAUTH_BASE, "https://github.com")}/login/oauth/access_token`, {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": USER_AGENT },
        body: JSON.stringify({ client_id: env.GH_CLIENT_ID, client_secret: env.GH_CLIENT_SECRET, code, redirect_uri: redirectUri }),
      });
      const grant = await exchanged.json();
      if (!exchanged.ok || typeof grant.access_token !== "string") throw new Error("GitHub refused the code");
      const answered = await fetch(`${base(env.GITHUB_API_BASE, "https://api.github.com")}/user`, {
        headers: {
          Authorization: `Bearer ${grant.access_token}`,
          Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": USER_AGENT,
        },
      });
      const user = await answered.json();
      if (!answered.ok || !Number.isSafeInteger(user.id) || typeof user.login !== "string" || !user.login) {
        throw new Error("GitHub did not name the account");
      }
      return { id: String(user.id), login: user.login };
    },
  },
  orcid: {
    config: ["ORCID_CLIENT_ID", "ORCID_CLIENT_SECRET"],
    authorizeUrl(env, redirectUri, state) {
      const query = new URLSearchParams({
        client_id: env.ORCID_CLIENT_ID,
        response_type: "code",
        scope: "/authenticate",
        redirect_uri: redirectUri,
        state,
      });
      return `${base(env.ORCID_BASE, "https://orcid.org")}/oauth/authorize?${query}`;
    },
    async identity(env, code, redirectUri) {
      const exchanged = await fetch(`${base(env.ORCID_BASE, "https://orcid.org")}/oauth/token`, {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded", "User-Agent": USER_AGENT },
        body: new URLSearchParams({
          client_id: env.ORCID_CLIENT_ID,
          client_secret: env.ORCID_CLIENT_SECRET,
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri,
        }).toString(),
      });
      const grant = await exchanged.json();
      if (!exchanged.ok || !isOrcidId(grant.orcid)) throw new Error("ORCID did not name the record");
      // A record whose name is private has none here.
      const name = typeof grant.name === "string" && grant.name.trim() ? grant.name.trim().slice(0, 200) : null;
      return { id: grant.orcid, name };
    },
  },
};

const callbackUrl = (request, provider) => `${new URL(request.url).origin}/auth/${provider}/callback`;

/** Step 1: send the browser to the provider. */
export async function startSignIn(request, env, providerName) {
  const provider = PROVIDERS[providerName];
  requireConfig(env, ["SESSION_KEY", ...provider.config]);
  const params = new URL(request.url).searchParams;
  const returnUrl = allowedReturnUrl(env, params.get("return"));
  if (!returnUrl) throw new HttpError(400, "bad_return", "A sign-in can only return to the Tool Store.");
  const challenge = params.get("challenge");
  if (!CHALLENGE.test(challenge || "")) {
    throw new HttpError(400, "bad_challenge", "The challenge must be the base64url SHA-256 of the verifier.");
  }
  const state = await signToken(env.SESSION_KEY, "state", { p: providerName, ret: returnUrl, ch: challenge }, STATE_SECONDS);
  return redirect(provider.authorizeUrl(env, callbackUrl(request, providerName), state));
}

/** Step 2: the provider's answer, taken back to the page as a code or an error. */
export async function finishSignIn(request, env, providerName) {
  const provider = PROVIDERS[providerName];
  requireConfig(env, ["SESSION_KEY", ...provider.config]);
  const params = new URL(request.url).searchParams;
  const state = await verifyToken(env.SESSION_KEY, "state", params.get("state"));
  const returnUrl = state && state.p === providerName ? allowedReturnUrl(env, state.ret) : null;
  if (!returnUrl) {
    throw new HttpError(400, "bad_state", "This sign-in link is not valid or has expired. Start again from the Tool Store.");
  }
  const back = (fragment) => redirect(`${returnUrl}#${fragment}`);
  if (params.get("error")) return back(`pv_error=${params.get("error") === "access_denied" ? "denied" : "provider_error"}`);
  const code = params.get("code");
  if (!code) return back("pv_error=provider_error");
  let who;
  try {
    who = await provider.identity(env, code, callbackUrl(request, providerName));
  } catch {
    return back("pv_error=exchange_failed");
  }
  const proof = await signToken(env.SESSION_KEY, "code", { p: providerName, ...who, ch: state.ch }, CODE_SECONDS);
  return back(`pv_code=${proof}`);
}

/** What a session says about its account, as the page may show it. */
export function describeSession(session) {
  return session.p === "github"
    ? { provider: "github", login: session.login }
    : { provider: "orcid", orcid: session.id, name: session.name ?? null };
}

/** Step 3: the code and its verifier become a session token. */
export async function exchangeCode(request, env) {
  requireConfig(env, ["SESSION_KEY"]);
  const body = await readJsonObject(request);
  const proof = await verifyToken(env.SESSION_KEY, "code", body.code);
  if (!proof) throw new HttpError(400, "bad_code", "This sign-in code is not valid or has expired.");
  const verifier = body.verifier;
  if (typeof verifier !== "string" || !VERIFIER.test(verifier) || (await sha256Base64Url(verifier)) !== proof.ch) {
    throw new HttpError(400, "bad_verifier", "This sign-in was not started in this browser.");
  }
  const account = proof.p === "github" ? { p: "github", id: proof.id, login: proof.login } : { p: "orcid", id: proof.id, name: proof.name ?? null };
  const now = Date.now();
  const token = await signToken(env.SESSION_KEY, "session", account, SESSION_SECONDS, now);
  if (account.p === "github") await followGithubLogin(env, account);
  return json(
    { token, expires: new Date(now + SESSION_SECONDS * 1000).toISOString(), session: describeSession(account) },
    200,
    { "Cache-Control": "no-store" },
  );
}

/** The session a request carries, or a 401. */
export async function requireSession(request, env) {
  requireConfig(env, ["SESSION_KEY"]);
  const match = /^Bearer\s+(\S+)$/i.exec(request.headers.get("Authorization") || "");
  const session = match ? await verifyToken(env.SESSION_KEY, "session", match[1]) : null;
  if (!session || (session.p !== "github" && session.p !== "orcid") || typeof session.id !== "string") {
    throw new HttpError(401, "unauthorized", "Sign in to do this.");
  }
  return session;
}
