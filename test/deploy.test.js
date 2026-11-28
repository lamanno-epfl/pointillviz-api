// scripts/deploy.mjs against a stand-in for Wrangler and for Cloudflare's API: the
// order of its steps, which secrets it sends, and when it refuses to go on.

import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EXISTING = { uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", name: "pointillviz" };
const ALL_FOUR = ["GH_CLIENT_SECRET", "ORCID_CLIENT_SECRET", "SESSION_KEY", "VOTER_KEY"];

// One local server plays Cloudflare's API (the Worker's secret names) and the deployed
// Worker's /health; each test sets what they answer.
const cloud = { secrets: null, apiStatus: null, health: { ok: true, database: true }, requests: [] };
let server;
let base;

before(async () => {
  server = createServer((request, response) => {
    cloud.requests.push({ url: request.url, authorization: request.headers.authorization });
    const send = (status, body) => {
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(body));
    };
    if (request.url === "/worker/health") return send(200, cloud.health);
    if (request.url === "/api/accounts/account-1/workers/scripts/pointillviz-api/secrets") {
      if (cloud.apiStatus) return send(cloud.apiStatus, { success: false, errors: [{ code: 10000, message: "Authentication error" }], result: null });
      if (cloud.secrets === null) return send(404, { success: false, errors: [{ code: 10007, message: "This Worker does not exist on your account." }], result: null });
      return send(200, { success: true, errors: [], result: cloud.secrets.map((name) => ({ name, type: "secret_text" })) });
    }
    send(404, { success: false, errors: [{ code: 7003, message: "no route" }] });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

/** Run the script in a folder of its own; answers its exit status, its output and what "Wrangler" saw. */
async function run({ databases = [], votes = 0, secrets = null, apiStatus = null, health = { ok: true, database: true }, env = {} } = {}) {
  Object.assign(cloud, { secrets, apiStatus, health, requests: [] });
  const folder = mkdtempSync(path.join(tmpdir(), "deploy-test-"));
  copyFileSync(path.join(ROOT, "wrangler.toml"), path.join(folder, "wrangler.toml"));
  const stateFile = path.join(folder, "state.json");
  writeFileSync(stateFile, JSON.stringify({ calls: [], databases, votes, deploys: [] }));
  const child = spawn(process.execPath, [path.join(ROOT, "scripts", "deploy.mjs")], {
    cwd: folder,
    env: {
      PATH: process.env.PATH,
      WRANGLER_BIN: path.join(ROOT, "test", "support", "fake-wrangler.mjs"),
      FAKE_STATE: stateFile,
      RUNNER_TEMP: folder,
      CLOUDFLARE_API_TOKEN: "cloudflare-token-value",
      CLOUDFLARE_ACCOUNT_ID: "account-1",
      CLOUDFLARE_API_BASE_URL: `${base}/api`,
      HEALTH_URL: `${base}/worker`,
      HEALTH_ATTEMPTS: "2",
      HEALTH_WAIT_MS: "10",
      GH_CLIENT_SECRET: "github-secret-value",
      ORCID_CLIENT_SECRET: "orcid-secret-value",
      ...env,
    },
  });
  let output = "";
  child.stdout.on("data", (chunk) => (output += chunk));
  child.stderr.on("data", (chunk) => (output += chunk));
  const status = await new Promise((resolve) => child.on("close", resolve));
  const state = JSON.parse(readFileSync(stateFile, "utf8"));
  const config = readFileSync(path.join(folder, "wrangler.toml"), "utf8");
  const left = state.deploys.filter((deploy) => deploy.filePath && existsSync(deploy.filePath)).length;
  rmSync(folder, { recursive: true, force: true });
  return { status, output, state, config, left, calls: state.calls.map((call) => call.slice(0, 3).join(" ")) };
}

describe("the deploy script", () => {
  it("sets a new account up: database, migrations, the Worker and its four secrets", async () => {
    const { status, output, state, config, left, calls } = await run();
    assert.equal(status, 0, output);
    assert.deepEqual(calls, ["d1 list --json", "d1 create pointillviz", "d1 list --json", "d1 migrations apply", "d1 execute pointillviz", "deploy --secrets-file " + state.deploys[0].filePath]);
    assert.deepEqual(state.calls[1], ["d1", "create", "pointillviz", "--jurisdiction", "eu"]);
    assert.equal(state.migrated, "pointillviz");
    assert.match(config, /^database_id = "11111111-2222-3333-4444-555555555555"$/m);
    const [deploy] = state.deploys;
    assert.equal(deploy.databaseId, "11111111-2222-3333-4444-555555555555");
    assert.deepEqual(Object.keys(deploy.secrets).sort(), ALL_FOUR);
    assert.equal(deploy.secrets.GH_CLIENT_SECRET, "github-secret-value");
    assert.equal(deploy.secrets.ORCID_CLIENT_SECRET, "orcid-secret-value");
    assert.match(deploy.secrets.SESSION_KEY, /^[A-Za-z0-9_-]{43}$/);
    assert.match(deploy.secrets.VOTER_KEY, /^[A-Za-z0-9_-]{43}$/);
    assert.notEqual(deploy.secrets.SESSION_KEY, deploy.secrets.VOTER_KEY);
    assert.equal(deploy.fileMode, "600");
    assert.equal(left, 0, "the secrets file is removed");
    for (const secret of [...Object.values(deploy.secrets), "cloudflare-token-value"]) assert.equal(output.includes(secret), false);
    assert.match(output, /\/worker\/health -> \{"ok":true,"database":true\}/);
    assert.equal(cloud.requests[0].authorization, "Bearer cloudflare-token-value");
  });

  it("keeps the keys a Worker already has", async () => {
    const { status, output, state, config, calls } = await run({ databases: [EXISTING], votes: 12, secrets: ALL_FOUR });
    assert.equal(status, 0, output);
    assert.deepEqual(calls.slice(0, 2), ["d1 list --json", "d1 migrations apply"]);
    assert.equal(calls.some((call) => call.startsWith("d1 create") || call.startsWith("d1 execute")), false);
    assert.match(config, new RegExp(`^database_id = "${EXISTING.uuid}"$`, "m"));
    assert.deepEqual(Object.keys(state.deploys[0].secrets).sort(), ["GH_CLIENT_SECRET", "ORCID_CLIENT_SECRET"]);
    const quiet = await run({ databases: [EXISTING], secrets: ALL_FOUR, env: { GH_CLIENT_SECRET: "", ORCID_CLIENT_SECRET: "" } });
    assert.equal(quiet.status, 0, quiet.output);
    assert.deepEqual(quiet.state.calls.at(-1), ["deploy"]);
    assert.equal(quiet.output.includes("::warning::"), false);
  });

  it("makes only the key that is missing", async () => {
    const { status, output, state } = await run({ databases: [EXISTING], secrets: ["GH_CLIENT_SECRET", "ORCID_CLIENT_SECRET", "VOTER_KEY"], votes: 5 });
    assert.equal(status, 0, output);
    assert.deepEqual(Object.keys(state.deploys[0].secrets).sort(), ["GH_CLIENT_SECRET", "ORCID_CLIENT_SECRET", "SESSION_KEY"]);
    assert.equal(state.calls.some((call) => call[1] === "execute"), false);
  });

  it("never makes a new voter key over votes that exist", async () => {
    const { status, output, state } = await run({ databases: [EXISTING], secrets: ["SESSION_KEY"], votes: 3 });
    assert.notEqual(status, 0);
    assert.match(output, /holds votes, but the Worker has no VOTER_KEY/);
    assert.equal(state.deploys.length, 0);
    const gone = await run({ databases: [EXISTING], secrets: null, votes: 3 });   // the Worker itself was deleted
    assert.notEqual(gone.status, 0);
    assert.equal(gone.state.deploys.length, 0);
    const empty = await run({ databases: [EXISTING], secrets: ["SESSION_KEY"], votes: 0 });
    assert.equal(empty.status, 0, empty.output);
    assert.deepEqual(Object.keys(empty.state.deploys[0].secrets).sort(), ["GH_CLIENT_SECRET", "ORCID_CLIENT_SECRET", "VOTER_KEY"]);
  });

  it("stops when Cloudflare does not say which secrets the Worker has", async () => {
    const { status, output, state } = await run({ databases: [EXISTING], apiStatus: 403 });
    assert.notEqual(status, 0);
    assert.match(output, /did not list the Worker's secrets \(status 403, codes 10000\)/);
    assert.equal(state.deploys.length, 0);
  });

  it("deploys without a sign-in's secret, and says so", async () => {
    const { status, output, state } = await run({ env: { GH_CLIENT_SECRET: "", ORCID_CLIENT_SECRET: "" }, health: { ok: false, database: true } });
    assert.equal(status, 0, output);
    assert.deepEqual(Object.keys(state.deploys[0].secrets).sort(), ["SESSION_KEY", "VOTER_KEY"]);
    assert.match(output, /::warning::GH_CLIENT_SECRET is not set/);
    assert.match(output, /::warning::ORCID_CLIENT_SECRET is not set/);
    assert.match(output, /::warning::The Worker is deployed, but not everything it needs is set/);
  });

  it("fails when the deployed Worker's database does not answer", async () => {
    const { status, output, state } = await run({ databases: [EXISTING], secrets: ALL_FOUR, health: { ok: false, database: false } });
    assert.notEqual(status, 0);
    assert.match(output, /the database does not answer/);
    assert.equal(state.deploys.length, 1);
  });

  it("needs the Cloudflare token and account", async () => {
    for (const name of ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"]) {
      const { status, output, state } = await run({ env: { [name]: "" } });
      assert.notEqual(status, 0);
      assert.match(output, new RegExp(`${name} is not set`));
      assert.equal(state.calls.length, 0);
    }
  });
});
