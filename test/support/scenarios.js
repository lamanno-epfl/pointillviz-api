// The Worker's behaviour, written once and run through either harness.

import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { signToken } from "../../src/tokens.js";
import { API, STORE } from "./harness.js";
import { HOSTS, REPO, SECRETS } from "./mock.js";

const RETURN = `${STORE}/tools/alpha-tool/?from=test`;
const ADA = { id: 1001, login: "Ada-Lovelace" };
const GRACE = { id: 1002, login: "grace" };
const CARBERRY = { orcid: "0000-0002-1825-0097", name: "Josiah Carberry" };
const SECOND = { orcid: "0000-0001-2345-6789", name: "Sofia Garcia" };

function proofKey() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

const startPath = (provider, returnUrl, challenge) =>
  `/auth/${provider}/start?return=${encodeURIComponent(returnUrl)}&challenge=${challenge}`;

/** Steps 1 and 2 of a sign-in, as a browser does them; answers the callback's redirect. */
async function throughProvider(h, provider, account, { returnUrl = RETURN, challenge } = {}) {
  const started = await h.request(startPath(provider, returnUrl, challenge));
  assert.equal(started.status, 302, JSON.stringify(started.body));
  const state = new URL(started.location).searchParams.get("state");
  const code = provider === "github" ? h.mock.githubCode(account) : h.mock.orcidCode(account);
  const returned = await h.request(`/auth/${provider}/callback?code=${code}&state=${encodeURIComponent(state)}`);
  assert.equal(returned.status, 302, JSON.stringify(returned.body));
  return { state, returned, fragment: new URLSearchParams(new URL(returned.location).hash.slice(1)) };
}

/** A whole sign-in; answers the session token. */
async function signIn(h, provider, account) {
  const { verifier, challenge } = proofKey();
  const { fragment } = await throughProvider(h, provider, account, { challenge });
  const exchanged = await h.request("/auth/token", { method: "POST", json: { code: fragment.get("pv_code"), verifier } });
  assert.equal(exchanged.status, 200, JSON.stringify(exchanged.body));
  return exchanged.body.token;
}

const vote = (h, token, tool, score) => h.request(`/votes/${tool}`, { method: "PUT", token, json: { score } });

export function defineSuite(label, makeHarness) {
  const withHarness = (overrides) => {
    const box = {};
    before(async () => Object.assign(box, await makeHarness(overrides)));
    after(async () => box.close && box.close());
    return box;
  };

  describe(`${label}: the service`, () => {
    const h = withHarness();

    it("reports what is in place", async () => {
      const health = await h.request("/health");
      assert.equal(health.status, 200);
      assert.deepEqual(health.body, { ok: true, database: true, sessions: true, votes: true, github: true, orcid: true });
    });

    it("answers unknown addresses and methods in JSON", async () => {
      const missing = await h.request("/nothing-here");
      assert.equal(missing.status, 404);
      assert.equal(missing.body.error, "not_found");
      assert.equal(typeof missing.body.message, "string");
      const wrong = await h.request("/ratings", { method: "POST", json: {} });
      assert.equal(wrong.status, 405);
      assert.equal(wrong.body.error, "method_not_allowed");
    });

    it("has no ratings and no authors to begin with", async () => {
      const ratings = await h.request("/ratings");
      assert.deepEqual(ratings.body, { tools: {} });
      assert.equal(ratings.headers.get("Cache-Control"), "public, max-age=60");
      const authors = await h.request("/authors");
      assert.deepEqual(authors.body, { authors: {} });
      assert.equal(authors.headers.get("Cache-Control"), "public, max-age=300");
    });
  });

  describe(`${label}: signing in`, () => {
    const h = withHarness();

    it("sends the browser to GitHub without asking for any scope", async () => {
      const { challenge } = proofKey();
      const started = await h.request(startPath("github", RETURN, challenge));
      assert.equal(started.status, 302);
      const authorize = new URL(started.location);
      assert.equal(authorize.origin + authorize.pathname, `${HOSTS.github}/login/oauth/authorize`);
      assert.equal(authorize.searchParams.get("client_id"), "github-client-id");
      assert.equal(authorize.searchParams.get("redirect_uri"), `${API}/auth/github/callback`);
      assert.equal(authorize.searchParams.get("scope"), null);
      assert.ok(authorize.searchParams.get("state"));
      assert.equal(started.headers.get("Cache-Control"), "no-store");
      assert.equal(started.headers.get("Referrer-Policy"), "no-referrer");
    });

    it("sends the browser to ORCID for its iD only", async () => {
      const { challenge } = proofKey();
      const started = await h.request(startPath("orcid", RETURN, challenge));
      const authorize = new URL(started.location);
      assert.equal(authorize.origin + authorize.pathname, `${HOSTS.orcid}/oauth/authorize`);
      assert.equal(authorize.searchParams.get("client_id"), "APP-ORCIDCLIENTID");
      assert.equal(authorize.searchParams.get("response_type"), "code");
      assert.equal(authorize.searchParams.get("scope"), "/authenticate");
      assert.equal(authorize.searchParams.get("redirect_uri"), `${API}/auth/orcid/callback`);
    });

    it("returns only to the Tool Store", async () => {
      const { challenge } = proofKey();
      for (const bad of ["https://evil.example/", "https://store.pointillviz.com.evil.example/", "http://store.pointillviz.com/", "javascript:alert(1)", "/tools/", "", "http://localhost:8090/"]) {
        const refused = await h.request(startPath("github", bad, challenge));
        assert.equal(refused.status, 400, bad);
        assert.equal(refused.body.error, "bad_return", bad);
      }
      const noReturn = await h.request(`/auth/github/start?challenge=${challenge}`);
      assert.equal(noReturn.body.error, "bad_return");
    });

    it("needs the challenge of a verifier", async () => {
      for (const bad of ["", "short", "x".repeat(44), "has space".padEnd(43, "a")]) {
        const refused = await h.request(startPath("github", RETURN, encodeURIComponent(bad)));
        assert.equal(refused.status, 400, bad);
        assert.equal(refused.body.error, "bad_challenge", bad);
      }
    });

    it("signs a GitHub account in and tells the page who it is", async () => {
      const { verifier, challenge } = proofKey();
      const { returned, fragment } = await throughProvider(h, "github", ADA, { returnUrl: `${RETURN}#old-fragment`, challenge });
      assert.equal(returned.location.split("#")[0], RETURN);
      assert.equal(returned.headers.get("Cache-Control"), "no-store");
      assert.deepEqual([...fragment.keys()], ["pv_code"]);
      const exchanged = await h.request("/auth/token", { method: "POST", json: { code: fragment.get("pv_code"), verifier } });
      assert.equal(exchanged.status, 200);
      assert.deepEqual(exchanged.body.session, { provider: "github", login: "Ada-Lovelace" });
      assert.equal(exchanged.headers.get("Cache-Control"), "no-store");
      const days = (Date.parse(exchanged.body.expires) - Date.now()) / 86400000;
      assert.ok(days > 29.9 && days <= 30, `expires in ${days} days`);
      const me = await h.request("/me", { token: exchanged.body.token });
      assert.equal(me.status, 200);
      assert.equal(me.body.provider, "github");
      assert.equal(me.body.login, "Ada-Lovelace");
      assert.deepEqual(me.body.votes, {});
      assert.equal(me.body.orcid_link, null);
    });

    it("signs an ORCID record in, with or without a public name", async () => {
      const named = await h.request("/me", { token: await signIn(h, "orcid", CARBERRY) });
      assert.deepEqual({ provider: named.body.provider, orcid: named.body.orcid, name: named.body.name }, { provider: "orcid", ...CARBERRY });
      assert.equal("orcid_link" in named.body, false);
      const unnamed = await h.request("/me", { token: await signIn(h, "orcid", { orcid: SECOND.orcid, name: null }) });
      assert.equal(unnamed.body.orcid, SECOND.orcid);
      assert.equal(unnamed.body.name, null);
    });

    it("gives a session only to the browser that holds the verifier", async () => {
      const { verifier, challenge } = proofKey();
      const { fragment } = await throughProvider(h, "github", ADA, { challenge });
      const code = fragment.get("pv_code");
      for (const wrong of [proofKey().verifier, "", undefined, 12345, verifier.slice(0, 42)]) {
        const refused = await h.request("/auth/token", { method: "POST", json: { code, verifier: wrong } });
        assert.equal(refused.status, 400, String(wrong));
        assert.equal(refused.body.error, "bad_verifier", String(wrong));
      }
      const granted = await h.request("/auth/token", { method: "POST", json: { code, verifier } });
      assert.equal(granted.status, 200);
    });

    it("refuses a code that is made up, altered or too old", async () => {
      const { verifier, challenge } = proofKey();
      const { fragment } = await throughProvider(h, "github", ADA, { challenge });
      const code = fragment.get("pv_code");
      const altered = code.slice(0, -3) + (code.endsWith("AAA") ? "BBB" : "AAA");
      const old = await signToken(h.env.SESSION_KEY, "code", { p: "github", id: "1001", login: "Ada-Lovelace", ch: challenge }, 120, Date.now() - 121000);
      const session = await signToken(h.env.SESSION_KEY, "session", { p: "github", id: "1001", login: "Ada-Lovelace", ch: challenge }, 120);
      for (const bad of ["nonsense", "", altered, old, session, undefined]) {
        const refused = await h.request("/auth/token", { method: "POST", json: { code: bad, verifier } });
        assert.equal(refused.status, 400);
        assert.equal(refused.body.error, "bad_code");
      }
      const notJson = await h.request("/auth/token", { method: "POST", json: "{not json" });
      assert.equal(notJson.body.error, "bad_json");
    });

    it("refuses a state that is altered, too old, or made for something else", async () => {
      const { challenge } = proofKey();
      const started = await h.request(startPath("github", RETURN, challenge));
      const state = new URL(started.location).searchParams.get("state");
      const altered = state.slice(0, -3) + (state.endsWith("AAA") ? "BBB" : "AAA");
      const payloadSwapped = (() => {
        const [v, body, signature] = state.split(".");
        const payload = JSON.parse(Buffer.from(body, "base64url").toString());
        payload.ret = "https://evil.example/";
        return [v, Buffer.from(JSON.stringify(payload)).toString("base64url"), signature].join(".");
      })();
      const old = await signToken(h.env.SESSION_KEY, "state", { p: "github", ret: RETURN, ch: challenge }, 600, Date.now() - 601000);
      const elsewhere = await signToken(h.env.SESSION_KEY, "state", { p: "github", ret: "https://evil.example/", ch: challenge }, 600);
      const forOrcid = await signToken(h.env.SESSION_KEY, "state", { p: "orcid", ret: RETURN, ch: challenge }, 600);
      const session = await signToken(h.env.SESSION_KEY, "session", { p: "github", id: "1001", login: "x", ret: RETURN, ch: challenge }, 600);
      const otherKey = await signToken("another-key", "state", { p: "github", ret: RETURN, ch: challenge }, 600);
      for (const bad of [altered, payloadSwapped, old, elsewhere, forOrcid, session, otherKey, "nonsense", ""]) {
        const code = h.mock.githubCode(ADA);
        const refused = await h.request(`/auth/github/callback?code=${code}&state=${encodeURIComponent(bad)}`);
        assert.equal(refused.status, 400);
        assert.equal(refused.body.error, "bad_state");
      }
      const noState = await h.request(`/auth/github/callback?code=${h.mock.githubCode(ADA)}`);
      assert.equal(noState.body.error, "bad_state");
    });

    it("takes a refusal or a failure back to the page as an error", async () => {
      const { challenge } = proofKey();
      const stateOf = async (provider) => new URL((await h.request(startPath(provider, RETURN, challenge))).location).searchParams.get("state");
      const state = encodeURIComponent(await stateOf("github"));
      const declined = await h.request(`/auth/github/callback?error=access_denied&error_description=no&state=${state}`);
      assert.equal(declined.status, 302);
      assert.equal(declined.location, `${RETURN}#pv_error=denied`);
      const other = await h.request(`/auth/github/callback?error=server_error&state=${state}`);
      assert.equal(other.location, `${RETURN}#pv_error=provider_error`);
      const noCode = await h.request(`/auth/github/callback?state=${state}`);
      assert.equal(noCode.location, `${RETURN}#pv_error=provider_error`);
      const badCode = await h.request(`/auth/github/callback?code=never-issued&state=${state}`);
      assert.equal(badCode.location, `${RETURN}#pv_error=exchange_failed`);
      const orcidState = encodeURIComponent(await stateOf("orcid"));
      const orcidDeclined = await h.request(`/auth/orcid/callback?error=access_denied&state=${orcidState}`);
      assert.equal(orcidDeclined.location, `${RETURN}#pv_error=denied`);
      const badRecord = h.mock.orcidCode({ orcid: "0000-0002-1825-0098", name: "Wrong Check" });
      const refused = await h.request(`/auth/orcid/callback?code=${badRecord}&state=${orcidState}`);
      assert.equal(refused.location, `${RETURN}#pv_error=exchange_failed`);
    });

    it("sends each client secret to its own provider only", async () => {
      await signIn(h, "github", GRACE);
      await signIn(h, "orcid", CARBERRY);
      const carriers = h.mock.calls.filter((call) => (call.body || "").includes(SECRETS.github) || (call.body || "").includes(SECRETS.orcid));
      assert.ok(carriers.length >= 2);
      for (const call of carriers) {
        const expected = call.body.includes(SECRETS.github) ? `${HOSTS.github}/login/oauth/access_token` : `${HOSTS.orcid}/oauth/token`;
        assert.equal(call.url, expected);
        assert.equal(call.method, "POST");
      }
      for (const call of h.mock.calls) assert.equal(call.url.includes(SECRETS.github) || call.url.includes(SECRETS.orcid), false);
    });
  });

  describe(`${label}: sessions`, () => {
    const h = withHarness();

    it("are required, and checked", async () => {
      const good = await signIn(h, "github", ADA);
      assert.equal((await h.request("/me", { token: good })).status, 200);
      const altered = good.slice(0, -3) + (good.endsWith("AAA") ? "BBB" : "AAA");
      const old = await signToken(h.env.SESSION_KEY, "session", { p: "github", id: "1001", login: "Ada-Lovelace" }, 3600, Date.now() - 3601000);
      const asCode = await signToken(h.env.SESSION_KEY, "code", { p: "github", id: "1001", login: "Ada-Lovelace" }, 3600);
      const otherKey = await signToken("another-key", "session", { p: "github", id: "1001", login: "Ada-Lovelace" }, 3600);
      const oddProvider = await signToken(h.env.SESSION_KEY, "session", { p: "gitlab", id: "1001" }, 3600);
      for (const bad of [undefined, "nonsense", altered, old, asCode, otherKey, oddProvider]) {
        for (const [path, options] of [["/me", {}], ["/votes/alpha-tool", { method: "PUT", json: { score: 5 } }], ["/votes/alpha-tool", { method: "DELETE" }], ["/link/orcid", { method: "PUT", json: {} }], ["/link/orcid", { method: "DELETE" }]]) {
          const refused = await h.request(path, { ...options, token: bad });
          assert.equal(refused.status, 401, `${path} ${options.method || "GET"}`);
          assert.equal(refused.body.error, "unauthorized");
        }
      }
      const wrongScheme = await h.request("/me", { headers: { Authorization: `Basic ${good}` } });
      assert.equal(wrongScheme.status, 401);
      assert.deepEqual((await h.request("/ratings")).body, { tools: {} });
    });
  });

  describe(`${label}: votes`, () => {
    const h = withHarness();
    const tokens = {};
    before(async () => {
      tokens.ada = await signIn(h, "github", ADA);
      tokens.grace = await signIn(h, "github", GRACE);
      tokens.carberry = await signIn(h, "orcid", CARBERRY);
    });

    it("counts one vote per account, which the account can change", async () => {
      const first = await vote(h, tokens.ada, "alpha-tool", 5);
      assert.equal(first.status, 200);
      assert.deepEqual(first.body, { tool: "alpha-tool", mine: 5, counts: [0, 0, 0, 0, 1], votes: 1, mean: 5 });
      assert.equal(first.headers.get("Cache-Control"), "no-store");
      const changed = await vote(h, tokens.ada, "alpha-tool", 3);
      assert.deepEqual(changed.body, { tool: "alpha-tool", mine: 3, counts: [0, 0, 1, 0, 0], votes: 1, mean: 3 });
      const again = await signIn(h, "github", ADA);   // a second session of the same account
      const same = await vote(h, again, "alpha-tool", 3);
      assert.equal(same.body.votes, 1);
    });

    it("adds up the votes of different accounts, GitHub and ORCID alike", async () => {
      const second = await vote(h, tokens.grace, "alpha-tool", 4);
      assert.deepEqual(second.body, { tool: "alpha-tool", mine: 4, counts: [0, 0, 1, 1, 0], votes: 2, mean: 3.5 });
      const third = await vote(h, tokens.carberry, "alpha-tool", 4);
      assert.deepEqual(third.body, { tool: "alpha-tool", mine: 4, counts: [0, 0, 1, 2, 0], votes: 3, mean: 3.67 });
      await vote(h, tokens.ada, "beta-tool", 1);
      const ratings = await h.request("/ratings");
      assert.deepEqual(ratings.body, {
        tools: {
          "alpha-tool": { counts: [0, 0, 1, 2, 0], votes: 3, mean: 3.67 },
          "beta-tool": { counts: [1, 0, 0, 0, 0], votes: 1, mean: 1 },
        },
      });
      assert.deepEqual((await h.request("/me", { token: tokens.ada })).body.votes, { "alpha-tool": 3, "beta-tool": 1 });
      assert.deepEqual((await h.request("/me", { token: tokens.carberry })).body.votes, { "alpha-tool": 4 });
    });

    it("stores the voter as a keyed hash and nothing else about the account", async () => {
      const rows = await h.rows("SELECT * FROM votes ORDER BY tool, provider, score");
      assert.equal(rows.length, 4);
      const hashOf = (provider, id) => createHmac("sha256", h.env.VOTER_KEY).update(`${provider}:${id}`).digest("hex");
      for (const row of rows) {
        assert.deepEqual(Object.keys(row).sort(), ["provider", "score", "tool", "updated_at", "voter"]);
        assert.match(row.voter, /^[0-9a-f]{64}$/);
        assert.ok(!Number.isNaN(Date.parse(row.updated_at)));
      }
      const voters = new Set(rows.map((row) => row.voter));
      assert.deepEqual(voters, new Set([hashOf("github", 1001), hashOf("github", 1002), hashOf("orcid", CARBERRY.orcid)]));
      assert.deepEqual(rows.filter((row) => row.provider === "orcid").map((row) => row.voter), [hashOf("orcid", CARBERRY.orcid)]);
      // Beside the hash, a row says nothing of the account: the other columns of every table.
      const throttle = await h.rows("SELECT * FROM throttle");
      for (const row of throttle) {
        assert.deepEqual(Object.keys(row).sort(), ["changes", "day", "voter"]);
        assert.ok(voters.has(row.voter));
        assert.match(row.day, /^\d{4}-\d{2}-\d{2}$/);
      }
      const tallies = await h.rows("SELECT * FROM tallies");
      for (const row of tallies) assert.deepEqual(Object.keys(row).sort(), ["n1", "n2", "n3", "n4", "n5", "tool"]);
      const beside = JSON.stringify([rows.map(({ voter, updated_at, ...rest }) => rest), tallies]);
      for (const secret of ["1001", "1002", "Ada", "grace", CARBERRY.orcid, "Carberry"]) assert.equal(beside.includes(secret), false, secret);
      assert.equal((await h.rows("SELECT COUNT(*) AS n FROM orcid_links"))[0].n, 0);
    });

    it("refuses scores that are not whole numbers from 1 to 5", async () => {
      for (const bad of [0, 6, 2.5, "5", null, true, [5], -1, 1e9]) {
        const refused = await vote(h, tokens.ada, "alpha-tool", bad);
        assert.equal(refused.status, 400, String(bad));
        assert.equal(refused.body.error, "bad_score", String(bad));
      }
      for (const body of [{}, { stars: 5 }]) {
        const refused = await h.request("/votes/alpha-tool", { method: "PUT", token: tokens.ada, json: body });
        assert.equal(refused.body.error, "bad_score");
      }
      for (const body of ["[5]", "5", "not json", ""]) {
        const refused = await h.request("/votes/alpha-tool", { method: "PUT", token: tokens.ada, json: body });
        assert.equal(refused.status, 400, body);
        assert.equal(refused.body.error, "bad_json", body);
      }
      const large = await h.request("/votes/alpha-tool", { method: "PUT", token: tokens.ada, json: { score: 5, pad: "x".repeat(9000) } });
      assert.equal(large.status, 413);
      assert.deepEqual((await h.request("/me", { token: tokens.ada })).body.votes, { "alpha-tool": 3, "beta-tool": 1 });
    });

    it("refuses tools the registry does not list", async () => {
      for (const bad of ["gamma-tool", "Alpha-Tool", "a", "alpha_tool", "alpha-tool-", "-alpha", "x".repeat(51), "alpha%20tool"]) {
        const put = await vote(h, tokens.ada, bad, 5);
        assert.equal(put.status, 404, bad);
        assert.equal(put.body.error, "unknown_tool", bad);
        const removed = await h.request(`/votes/${bad}`, { method: "DELETE", token: tokens.ada });
        assert.equal(removed.status, 404, bad);
      }
      assert.equal((await h.rows("SELECT COUNT(*) AS n FROM votes"))[0].n, 4);
    });

    it("takes a vote back", async () => {
      const removed = await h.request("/votes/alpha-tool", { method: "DELETE", token: tokens.ada });
      assert.equal(removed.status, 200);
      assert.deepEqual(removed.body, { tool: "alpha-tool", mine: null, counts: [0, 0, 0, 2, 0], votes: 2, mean: 4 });
      const twice = await h.request("/votes/alpha-tool", { method: "DELETE", token: tokens.ada });
      assert.deepEqual(twice.body, removed.body);
      const last = await h.request("/votes/beta-tool", { method: "DELETE", token: tokens.ada });
      assert.deepEqual(last.body, { tool: "beta-tool", mine: null, counts: [0, 0, 0, 0, 0], votes: 0, mean: null });
      assert.deepEqual((await h.request("/ratings")).body, { tools: { "alpha-tool": { counts: [0, 0, 0, 2, 0], votes: 2, mean: 4 } } });
      assert.deepEqual((await h.request("/me", { token: tokens.ada })).body.votes, {});
      assert.equal((await h.rows("SELECT COUNT(*) AS n FROM votes WHERE voter = ?", createHmac("sha256", h.env.VOTER_KEY).update("github:1001").digest("hex")))[0].n, 0);
    });

    it("keeps the totals equal to the votes", async () => {
      await vote(h, tokens.ada, "alpha-tool", 5);
      await vote(h, tokens.ada, "beta-tool", 2);
      await vote(h, tokens.grace, "beta-tool", 2);
      const counted = await h.rows("SELECT tool, score, COUNT(*) AS n FROM votes GROUP BY tool, score");
      const expected = {};
      for (const row of counted) (expected[row.tool] ||= [0, 0, 0, 0, 0])[row.score - 1] = row.n;
      const { tools } = (await h.request("/ratings")).body;
      assert.deepEqual(Object.fromEntries(Object.entries(tools).map(([tool, rating]) => [tool, rating.counts])), expected);
      assert.deepEqual(tools["alpha-tool"], { counts: [0, 0, 0, 2, 1], votes: 3, mean: 4.33 });
    });
  });

  describe(`${label}: the daily limit on changes`, () => {
    const h = withHarness({ MAX_CHANGES_PER_DAY: "3" });

    it("refuses an account's changes over the limit, and only that account's", async () => {
      const ada = await signIn(h, "github", ADA);
      const grace = await signIn(h, "github", GRACE);
      assert.equal((await vote(h, ada, "alpha-tool", 1)).status, 200);
      assert.equal((await vote(h, ada, "alpha-tool", 1)).status, 200);   // the same score is no change
      assert.equal((await vote(h, ada, "alpha-tool", 2)).status, 200);
      assert.equal((await h.request("/votes/alpha-tool", { method: "DELETE", token: ada })).status, 200);
      const over = await vote(h, ada, "alpha-tool", 4);
      assert.equal(over.status, 429);
      assert.equal(over.body.error, "rate_limited");
      assert.equal((await h.request("/votes/beta-tool", { method: "DELETE", token: ada })).status, 200);   // nothing to take back
      assert.equal((await vote(h, ada, "beta-tool", 5)).status, 429);
      assert.equal((await vote(h, grace, "alpha-tool", 5)).status, 200);
      assert.deepEqual((await h.request("/ratings")).body, { tools: { "alpha-tool": { counts: [0, 0, 0, 0, 1], votes: 1, mean: 5 } } });
      const counted = await h.rows("SELECT changes FROM throttle ORDER BY changes");
      assert.deepEqual(counted.map((row) => row.changes), [1, 3]);
    });

    it("forgets the counts of earlier days", async () => {
      await h.rows("INSERT INTO throttle (voter, day, changes) VALUES ('someone', '2000-01-01', 3)");
      const carberry = await signIn(h, "orcid", CARBERRY);
      assert.equal((await vote(h, carberry, "beta-tool", 3)).status, 200);
      assert.equal((await h.rows("SELECT COUNT(*) AS n FROM throttle WHERE day = '2000-01-01'"))[0].n, 0);
    });
  });

  describe(`${label}: linking an ORCID record`, () => {
    const h = withHarness();
    const tokens = {};
    before(async () => {
      tokens.ada = await signIn(h, "github", ADA);
      tokens.grace = await signIn(h, "github", GRACE);
      tokens.carberry = await signIn(h, "orcid", CARBERRY);
      tokens.second = await signIn(h, "orcid", SECOND);
    });
    const link = (token, orcidToken) => h.request("/link/orcid", { method: "PUT", token, json: { orcid_token: orcidToken } });

    it("needs a GitHub session and an ORCID session together", async () => {
      const asOrcid = await link(tokens.carberry, tokens.carberry);
      assert.equal(asOrcid.status, 403);
      assert.equal(asOrcid.body.error, "github_required");
      const altered = tokens.carberry.slice(0, -3) + (tokens.carberry.endsWith("AAA") ? "BBB" : "AAA");
      const old = await signToken(h.env.SESSION_KEY, "session", { p: "orcid", id: CARBERRY.orcid, name: CARBERRY.name }, 60, Date.now() - 61000);
      for (const bad of [tokens.grace, altered, old, "nonsense", "", undefined, 7]) {
        const refused = await link(tokens.ada, bad);
        assert.equal(refused.status, 400);
        assert.equal(refused.body.error, "bad_orcid_token");
      }
      assert.equal((await h.request("/link/orcid", { method: "PUT", json: { orcid_token: tokens.carberry } })).status, 401);
      assert.equal((await h.request("/link/orcid", { method: "DELETE", token: tokens.carberry })).status, 403);
      assert.deepEqual((await h.request("/authors")).body, { authors: {} });
    });

    it("shows the record beside the account, by lower-case login", async () => {
      const linked = await link(tokens.ada, tokens.carberry);
      assert.equal(linked.status, 200);
      assert.deepEqual(linked.body, CARBERRY);
      assert.deepEqual((await h.request("/authors")).body, { authors: { "ada-lovelace": { ...CARBERRY, github_id: "1001" } } });
      assert.deepEqual((await h.request("/me", { token: tokens.ada })).body.orcid_link, CARBERRY);
      assert.equal((await h.request("/me", { token: tokens.grace })).body.orcid_link, null);
      const rows = await h.rows("SELECT * FROM orcid_links");
      assert.equal(rows.length, 1);
      assert.deepEqual({ ...rows[0], linked_at: null }, { github_id: "1001", github_login: "Ada-Lovelace", orcid: CARBERRY.orcid, name: CARBERRY.name, linked_at: null });
    });

    it("keeps one record per account, and follows a renamed account", async () => {
      await link(tokens.ada, tokens.second);
      assert.deepEqual((await h.request("/authors")).body, { authors: { "ada-lovelace": { ...SECOND, github_id: "1001" } } });
      await link(tokens.grace, tokens.carberry);
      await signIn(h, "github", { id: 1001, login: "ada-renamed" });
      assert.deepEqual((await h.request("/authors")).body, {
        authors: { "ada-renamed": { ...SECOND, github_id: "1001" }, grace: { ...CARBERRY, github_id: "1002" } },
      });
    });

    it("gives a name that changed hands to the account that holds it now", async () => {
      // Account 1003 takes the name account 1001 left, then account 1004 the name "GRACE".
      const newcomer = await signIn(h, "github", { id: 1003, login: "Ada-Lovelace" });
      assert.deepEqual(Object.keys((await h.request("/authors")).body.authors).sort(), ["ada-renamed", "grace"]);
      await link(newcomer, tokens.carberry);
      assert.equal((await h.request("/authors")).body.authors["ada-lovelace"].github_id, "1003");
      await signIn(h, "github", { id: 1004, login: "GRACE" });   // not linked itself
      assert.deepEqual(Object.keys((await h.request("/authors")).body.authors).sort(), ["ada-lovelace", "ada-renamed"]);
      assert.deepEqual((await h.request("/me", { token: tokens.grace })).body.orcid_link, CARBERRY);   // the link itself stands
      await signIn(h, "github", { id: 1002, login: "grace-hopper" });
      assert.equal((await h.request("/authors")).body.authors["grace-hopper"].github_id, "1002");
      await h.request("/link/orcid", { method: "DELETE", token: newcomer });
      await h.request("/link/orcid", { method: "DELETE", token: await signIn(h, "github", { id: 1002, login: "grace" }) });
      await link(tokens.grace, tokens.carberry);
    });

    it("removes the link when the account asks", async () => {
      const removed = await h.request("/link/orcid", { method: "DELETE", token: tokens.ada });
      assert.equal(removed.status, 200);
      assert.deepEqual(removed.body, { orcid: null });
      assert.deepEqual((await h.request("/authors")).body, { authors: { grace: { ...CARBERRY, github_id: "1002" } } });
      assert.equal((await h.request("/me", { token: tokens.ada })).body.orcid_link, null);
      assert.equal((await h.request("/link/orcid", { method: "DELETE", token: tokens.ada })).status, 200);
    });
  });

  describe(`${label}: other origins`, () => {
    const h = withHarness({ ALLOWED_ORIGINS: `${STORE}, https://preview.pointillviz.com` });

    it("lets the listed origins read answers, errors included", async () => {
      for (const origin of [STORE, "https://preview.pointillviz.com"]) {
        const ratings = await h.request("/ratings", { origin });
        assert.equal(ratings.headers.get("Access-Control-Allow-Origin"), origin);
        assert.match(ratings.headers.get("Vary") || "", /Origin/);
        const refused = await h.request("/me", { origin });
        assert.equal(refused.status, 401);
        assert.equal(refused.headers.get("Access-Control-Allow-Origin"), origin);
      }
    });

    it("gives no other origin that right", async () => {
      for (const origin of ["https://evil.example", "http://store.pointillviz.com", "https://store.pointillviz.com.evil.example", "http://localhost:8090", "null"]) {
        const ratings = await h.request("/ratings", { origin });
        assert.equal(ratings.status, 200);
        assert.equal(ratings.headers.get("Access-Control-Allow-Origin"), null, origin);
        const preflight = await h.request("/votes/alpha-tool", { method: "OPTIONS", origin, headers: { "Access-Control-Request-Method": "PUT" } });
        assert.equal(preflight.status, 403, origin);
        assert.equal(preflight.headers.get("Access-Control-Allow-Origin"), null, origin);
      }
    });

    it("answers the preflight of an allowed origin", async () => {
      const preflight = await h.request("/votes/alpha-tool", {
        method: "OPTIONS",
        origin: STORE,
        headers: { "Access-Control-Request-Method": "PUT", "Access-Control-Request-Headers": "authorization, content-type" },
      });
      assert.equal(preflight.status, 204);
      assert.equal(preflight.headers.get("Access-Control-Allow-Origin"), STORE);
      for (const method of ["GET", "PUT", "POST", "DELETE"]) assert.match(preflight.headers.get("Access-Control-Allow-Methods"), new RegExp(method));
      assert.match(preflight.headers.get("Access-Control-Allow-Headers"), /Authorization/);
      assert.match(preflight.headers.get("Access-Control-Allow-Headers"), /Content-Type/);
    });

    it("returns a sign-in to any listed origin", async () => {
      const { challenge } = proofKey();
      const started = await h.request(startPath("github", "https://preview.pointillviz.com/publish/", challenge));
      assert.equal(started.status, 302);
    });
  });

  describe(`${label}: a developer's own computer`, () => {
    const h = withHarness({ DEV: "1" });

    it("is allowed when DEV is set, on http://localhost and http://127.0.0.1 only", async () => {
      const { challenge } = proofKey();
      for (const origin of ["http://localhost:8090", "http://127.0.0.1:5173", "http://localhost"]) {
        assert.equal((await h.request("/ratings", { origin })).headers.get("Access-Control-Allow-Origin"), origin);
        assert.equal((await h.request(startPath("github", `${origin}/publish/`, challenge))).status, 302, origin);
      }
      for (const origin of ["https://localhost:8090", "http://localhost.evil.example", "http://192.168.1.5:8090", "http://evil.example"]) {
        assert.equal((await h.request("/ratings", { origin })).headers.get("Access-Control-Allow-Origin"), null, origin);
        assert.equal((await h.request(startPath("github", `${origin}/publish/`, challenge))).status, 400, origin);
      }
    });
  });

  describe(`${label}: a service that is not configured yet`, () => {
    const cases = [
      ["no SESSION_KEY", { SESSION_KEY: undefined }],
      ["no VOTER_KEY", { VOTER_KEY: undefined }],
      ["no GitHub client secret", { GH_CLIENT_SECRET: undefined }],
      ["an empty GitHub client id", { GH_CLIENT_ID: "" }],
      ["no ORCID client", { ORCID_CLIENT_ID: "", ORCID_CLIENT_SECRET: undefined }],
    ];
    const boxes = cases.map(([, overrides]) => withHarness(overrides));
    const { challenge } = proofKey();
    const expectMissing = (response, name) => {
      assert.equal(response.status, 503);
      assert.equal(response.body.error, "not_configured");
      assert.match(response.body.message, new RegExp(name));
    };

    it("says so when the session key is missing", async () => {
      const h = boxes[0];
      expectMissing(await h.request(startPath("github", RETURN, challenge)), "SESSION_KEY");
      expectMissing(await h.request(startPath("orcid", RETURN, challenge)), "SESSION_KEY");
      expectMissing(await h.request("/auth/github/callback?code=x&state=y"), "SESSION_KEY");
      expectMissing(await h.request("/auth/token", { method: "POST", json: { code: "x", verifier: "y" } }), "SESSION_KEY");
      expectMissing(await h.request("/me", { token: "anything" }), "SESSION_KEY");
      expectMissing(await h.request("/votes/alpha-tool", { method: "PUT", token: "anything", json: { score: 5 } }), "SESSION_KEY");
      const health = await h.request("/health");
      assert.equal(health.body.ok, false);
      assert.equal(health.body.sessions, false);
      assert.equal((await h.request("/ratings")).status, 200);
    });

    it("says so when the voter key is missing", async () => {
      const h = boxes[1];
      const ada = await signIn(h, "github", ADA);
      expectMissing(await vote(h, ada, "alpha-tool", 5), "VOTER_KEY");
      expectMissing(await h.request("/votes/alpha-tool", { method: "DELETE", token: ada }), "VOTER_KEY");
      expectMissing(await h.request("/me", { token: ada }), "VOTER_KEY");
      assert.deepEqual((await h.request("/health")).body, { ok: false, database: true, sessions: true, votes: false, github: true, orcid: true });
      assert.equal((await h.rows("SELECT COUNT(*) AS n FROM votes"))[0].n, 0);
    });

    it("says so for the provider that has no client, and serves the other", async () => {
      expectMissing(await boxes[2].request(startPath("github", RETURN, challenge)), "GH_CLIENT_SECRET");
      assert.equal((await boxes[2].request(startPath("orcid", RETURN, challenge))).status, 302);
      assert.deepEqual((await boxes[2].request("/health")).body, { ok: true, database: true, sessions: true, votes: true, github: false, orcid: true });
      expectMissing(await boxes[3].request(startPath("github", RETURN, challenge)), "GH_CLIENT_ID");
      expectMissing(await boxes[4].request(startPath("orcid", RETURN, challenge)), "ORCID_CLIENT_ID, ORCID_CLIENT_SECRET");
      assert.equal((await boxes[4].request(startPath("github", RETURN, challenge))).status, 302);
    });
  });

  describe(`${label}: the registry`, () => {
    const h = withHarness();

    it("must be reachable once before any vote is taken", async () => {
      const ada = await signIn(h, "github", ADA);
      h.mock.registryStatus = 500;
      const refused = await vote(h, ada, "alpha-tool", 5);
      assert.equal(refused.status, 503);
      assert.equal(refused.body.error, "registry_unavailable");
      h.mock.registryStatus = 200;
      assert.equal((await vote(h, ada, "alpha-tool", 5)).status, 200);
      const reads = h.mock.calls.filter((call) => call.url.startsWith(HOSTS.registry)).length;
      h.mock.registryStatus = 500;
      assert.equal((await vote(h, ada, "beta-tool", 4)).status, 200);   // the ids read a moment ago still stand
      assert.equal(h.mock.calls.filter((call) => call.url.startsWith(HOSTS.registry)).length, reads);
    });
  });

  describe(`${label}: downloads and the ranking`, () => {
    const h = withHarness();
    const release = (tag, assets) => ({ tag_name: tag, draft: false, assets: assets.map(([name, download_count]) => ({ name, download_count })) });
    const releaseCalls = () => h.mock.calls.filter((call) => call.url.startsWith(`${HOSTS.githubApi}/repos/${REPO}/releases`));
    // What the Worker starts after an answer (reading the downloads) is seen by a later request.
    const eventually = async (check) => {
      for (let attempt = 0; attempt < 100; attempt++) {
        const stats = (await h.request("/stats")).body;
        if (check(stats)) return stats;
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      assert.fail("the statistics never reached the expected state");
    };
    const makeStale = async () => {
      const longAgo = new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString();
      for (const name of ["downloads_at", "downloads_tried_at"]) {
        await h.rows("INSERT INTO facts (name, value) VALUES (?1, ?2) ON CONFLICT (name) DO UPDATE SET value = excluded.value", name, longAgo);
      }
    };

    it("starts with nothing: no votes, no downloads, every score 0", async () => {
      h.mock.releasesStatus = 503;   // GitHub cannot be read yet
      const stats = await h.request("/stats");
      assert.equal(stats.status, 200);
      assert.deepEqual(stats.body, { tools: {}, prior: { mean: 3, weight: 5 }, downloads_at: null });
      assert.equal(stats.headers.get("Cache-Control"), "public, max-age=60");
      h.mock.releasesStatus = 200;
    });

    it("sums GitHub's download counts over every release of a tool", async () => {
      h.mock.releases = [
        release("alpha-tool-v1.1.0", [["alpha-tool-1.1.0.pvtool", 40], ["notes.txt", 900]]),
        release("alpha-tool-v1.0.0", [["alpha-tool-1.0.0.pvtool", 2]]),
        release("beta-tool-v2.0.0", [["beta-tool-2.0.0.pvtool", 7]]),
        release("nightly", [["alpha-tool-9.9.9.pvtool", 500]]),            // not a tool's release
        { ...release("gamma-tool-v1.0.0", [["gamma-tool-1.0.0.pvtool", 3]]), draft: true },
      ];
      await makeStale();   // the reading started above was refused; the next one may start now
      const stats = await eventually((body) => Boolean(body.tools["alpha-tool"]));
      assert.deepEqual(stats.tools, {
        "alpha-tool": { votes: 0, mean: null, counts: [0, 0, 0, 0, 0], score: 0, downloads: 42 },
        "beta-tool": { votes: 0, mean: null, counts: [0, 0, 0, 0, 0], score: 0, downloads: 7 },
      });
      assert.ok(!Number.isNaN(Date.parse(stats.downloads_at)));
      // The sign-in app's credentials are sent, and never to another host.
      const sent = releaseCalls().at(-1).headers.authorization;
      assert.equal(sent, `Basic ${Buffer.from(`github-client-id:${SECRETS.github}`).toString("base64")}`);
      for (const call of h.mock.calls) {
        if (!call.url.startsWith(HOSTS.githubApi)) assert.ok(!String(call.headers.authorization || "").startsWith("Basic "));
      }
    });

    it("reads GitHub at most once an hour, and keeps the last counts when GitHub fails", async () => {
      const before = releaseCalls().length;
      h.mock.releases = [release("alpha-tool-v1.1.0", [["alpha-tool-1.1.0.pvtool", 99]])];
      for (let i = 0; i < 3; i++) await h.request("/stats");
      await new Promise((resolve) => setTimeout(resolve, 150));
      assert.equal(releaseCalls().length, before);
      assert.equal((await h.request("/stats")).body.tools["alpha-tool"].downloads, 42);

      h.mock.releasesStatus = 500;
      await makeStale();
      await h.request("/stats");
      await new Promise((resolve) => setTimeout(resolve, 300));
      assert.ok(releaseCalls().length > before);
      const kept = (await h.request("/stats")).body;
      assert.equal(kept.tools["alpha-tool"].downloads, 42);
      assert.equal(kept.tools["beta-tool"].downloads, 7);

      h.mock.releasesStatus = 200;
      await makeStale();
      const stats = await eventually((body) => body.tools["alpha-tool"].downloads === 99);
      assert.equal(stats.tools["beta-tool"], undefined);   // no release of it is listed any more
    });

    it("reads without the app's credentials when GitHub refuses them", async () => {
      h.mock.appCredentialsAccepted = false;
      h.mock.releases = [release("beta-tool-v2.0.0", [["beta-tool-2.0.0.pvtool", 11]])];
      await makeStale();
      const stats = await eventually((body) => body.tools["beta-tool"] && body.tools["beta-tool"].downloads === 11);
      assert.equal(stats.tools["alpha-tool"], undefined);
      assert.equal(releaseCalls().at(-1).headers.authorization, undefined);
      h.mock.appCredentialsAccepted = true;
    });

    it("follows the pages of a long list of releases", async () => {
      h.mock.releases = Array.from({ length: 205 }, (_, i) => release(`alpha-tool-v1.0.${i}`, [[`alpha-tool-1.0.${i}.pvtool`, 1]]));
      const before = releaseCalls().length;
      await makeStale();
      await eventually((body) => body.tools["alpha-tool"] && body.tools["alpha-tool"].downloads === 205);
      assert.equal(releaseCalls().length - before, 3);
    });

    it("ranks by a Bayesian average, so one 5 does not outrank many good votes", async () => {
      const voters = [];
      for (let i = 0; i < 6; i++) voters.push(await signIn(h, "github", { id: 2000 + i, login: `voter-${i}` }));
      // alpha-tool: 5, 5, 5, 4, 4 (mean 4.6 over five votes); beta-tool: one 5.
      for (const [i, score] of [5, 5, 5, 4, 4].entries()) assert.equal((await vote(h, voters[i], "alpha-tool", score)).status, 200);
      assert.equal((await vote(h, voters[5], "beta-tool", 5)).status, 200);
      const { tools, prior } = (await h.request("/stats")).body;
      // Every tool starts as five votes of 3: (15 + 23) / 10 and (15 + 5) / 6.
      assert.deepEqual(prior, { mean: 3, weight: 5 });
      assert.deepEqual({ ...tools["alpha-tool"], downloads: 0 }, { votes: 5, mean: 4.6, counts: [0, 0, 0, 2, 3], score: 3.8, downloads: 0 });
      assert.deepEqual({ ...tools["beta-tool"], downloads: 0 }, { votes: 1, mean: 5, counts: [0, 0, 0, 0, 1], score: 3.3333, downloads: 0 });
      assert.ok(tools["alpha-tool"].mean < tools["beta-tool"].mean);
      assert.ok(tools["alpha-tool"].score > tools["beta-tool"].score);
      // In a store this small, alpha-tool's mean is nearly the mean of every vote, and it
      // still outranks the single 5: (15 + 73) / 20.
      const more = [];
      for (let i = 0; i < 10; i++) more.push(await signIn(h, "github", { id: 3000 + i, login: `more-${i}` }));
      for (const token of more) assert.equal((await vote(h, token, "alpha-tool", 5)).status, 200);
      const later = (await h.request("/stats")).body.tools;
      assert.equal(later["alpha-tool"].score, 4.4);
      assert.ok(later["alpha-tool"].mean < later["beta-tool"].mean);
      assert.ok(later["alpha-tool"].score > later["beta-tool"].score);
      // A vote taken back leaves nothing to say about the tool: it is listed again only
      // with its downloads, and its score is 0.
      assert.equal((await h.request("/votes/beta-tool", { method: "DELETE", token: voters[5] })).status, 200);
      assert.equal((await h.request("/stats")).body.tools["beta-tool"], undefined);
      h.mock.releases = [release("beta-tool-v2.0.0", [["beta-tool-2.0.0.pvtool", 4]])];
      await makeStale();
      const stats = await eventually((body) => Boolean(body.tools["beta-tool"]));
      assert.deepEqual(stats.tools["beta-tool"], { votes: 0, mean: null, counts: [0, 0, 0, 0, 0], score: 0, downloads: 4 });
    });
  });
}
