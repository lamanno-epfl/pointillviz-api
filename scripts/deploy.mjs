#!/usr/bin/env node
// Deploy the Worker and everything it needs, in the order that keeps it working:
//
//   1. find the D1 database by its name, or create it, and write its id into wrangler.toml;
//   2. apply the migrations that are not applied yet;
//   3. deploy, together with the secrets:
//        GH_CLIENT_SECRET, ORCID_CLIENT_SECRET   from this process's environment, when set;
//        SESSION_KEY, VOTER_KEY                  made here, at random, when the Worker has none.
//      Secrets the Worker already has and that are not sent again stay as they are.
//   4. ask the deployed Worker's /health whether its database answers.
//
// Needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID in the environment. No secret is
// printed. Run from the repository's root:
//
//     node scripts/deploy.mjs
//
// VOTER_KEY must stay the same for as long as the database lives: a vote names its
// voter by a hash made with it, so under another key nobody could change the vote
// they cast before. This script therefore never replaces one, and refuses to make a
// new one while the database already holds votes.

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const CONFIG = "wrangler.toml";
const DATABASE = process.env.D1_NAME || "pointillviz";
// Where a new database is made. A jurisdiction cannot be changed afterwards.
const CREATE_FLAGS = (process.env.D1_CREATE_FLAGS ?? "--jurisdiction eu").split(/\s+/).filter(Boolean);
const MADE_HERE = ["SESSION_KEY", "VOTER_KEY"];
const FROM_ENVIRONMENT = ["GH_CLIENT_SECRET", "ORCID_CLIENT_SECRET"];
const API = (process.env.CLOUDFLARE_API_BASE_URL || "https://api.cloudflare.com/client/v4").replace(/\/+$/, "");
// Cloudflare's codes for "this account has no Worker of that name".
const NO_SUCH_WORKER = [10007, 10090];

// WRANGLER_BIN names another executable to run in Wrangler's place.
const [command, ...prefix] = process.env.WRANGLER_BIN ? [process.env.WRANGLER_BIN] : ["npx", "--no-install", "wrangler"];

const warn = (message) => console.log(`::warning::${message}`);

/** Run Wrangler; its output is shown as it comes, or returned when `capture` is set. */
function wrangler(args, { capture = false } = {}) {
  console.log(`$ wrangler ${args.map((arg, i) => (args[i - 1] === "--secrets-file" ? "<file>" : arg)).join(" ")}`);
  const done = spawnSync(command, [...prefix, ...args], {
    encoding: "utf8",
    stdio: ["ignore", capture ? "pipe" : "inherit", "inherit"],
    env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
  });
  if (done.error) throw done.error;
  if (done.status !== 0) throw new Error(`wrangler ${args.slice(0, 2).join(" ")} ended with status ${done.status}`);
  return done.stdout ?? "";
}

/** The JSON in Wrangler's output, wherever a line of it begins. */
function jsonOf(text, what) {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s*[[{]/.test(lines[i])) continue;
    try {
      return JSON.parse(lines.slice(i).join("\n"));
    } catch {
      // not there: try the next line that opens a bracket
    }
  }
  throw new Error(`Wrangler's ${what} is not JSON.`);
}

const workerName = () => /^name = "([^"]+)"$/m.exec(readFileSync(CONFIG, "utf8"))?.[1] ?? "";

function databaseId() {
  const find = () => jsonOf(wrangler(["d1", "list", "--json"], { capture: true }), "list of databases").find((db) => db.name === DATABASE);
  let database = find();
  if (!database) {
    wrangler(["d1", "create", DATABASE, ...CREATE_FLAGS]);
    database = find();
  }
  if (!database || !/^[0-9a-f-]{36}$/.test(database.uuid ?? "")) throw new Error(`The database ${DATABASE} was not found after it was created.`);
  return database.uuid;
}

function writeDatabaseId(id) {
  const config = readFileSync(CONFIG, "utf8");
  const line = /^database_id = ".*"$/m;
  if (!line.test(config)) throw new Error(`${CONFIG} has no database_id line to fill.`);
  writeFileSync(CONFIG, config.replace(line, `database_id = "${id}"`));
}

/** The names of the secrets the Worker has; null when there is no such Worker yet. */
async function secretNames(worker) {
  const { CLOUDFLARE_API_TOKEN: token, CLOUDFLARE_ACCOUNT_ID: account } = process.env;
  const answered = await fetch(`${API}/accounts/${account}/workers/scripts/${worker}/secrets`, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
  });
  const body = await answered.json().catch(() => null);
  if (answered.ok && body && body.success && Array.isArray(body.result)) return body.result.map((secret) => secret.name);
  const codes = ((body && body.errors) || []).map((error) => error.code);
  if (codes.some((code) => NO_SUCH_WORKER.includes(code))) return null;
  throw new Error(`Cloudflare did not list the Worker's secrets (status ${answered.status}, codes ${codes.join(", ") || "none"}).`);
}

function votesHeld() {
  const answered = jsonOf(wrangler(["d1", "execute", DATABASE, "--remote", "--json", "--command", "SELECT COUNT(*) AS n FROM votes"], { capture: true }), "count of votes");
  const count = Number(answered?.[0]?.results?.[0]?.n);
  if (!Number.isInteger(count)) throw new Error("The database did not say how many votes it holds.");
  return count;
}

async function secretsToSend(worker) {
  const present = (await secretNames(worker)) ?? [];
  const secrets = {};
  for (const name of FROM_ENVIRONMENT) {
    if (process.env[name]) secrets[name] = process.env[name];
    else if (!present.includes(name)) warn(`${name} is not set: that sign-in answers "not configured" until it is.`);
  }
  for (const name of MADE_HERE) {
    if (present.includes(name)) continue;
    if (name === "VOTER_KEY" && votesHeld() > 0) {
      throw new Error(
        "The database holds votes, but the Worker has no VOTER_KEY. A new key would cut every voter off from the vote they cast. " +
          "Put the key those votes were made with back (wrangler secret put VOTER_KEY), then deploy again.",
      );
    }
    secrets[name] = randomBytes(32).toString("base64url");
    console.log(`${name}: made now (the Worker had none).`);
  }
  return secrets;
}

function deploy(secrets) {
  const names = Object.keys(secrets);
  if (!names.length) return wrangler(["deploy"], { capture: true });
  const folder = mkdtempSync(path.join(process.env.RUNNER_TEMP || tmpdir(), "deploy-"));
  const file = path.join(folder, "secrets.json");
  try {
    writeFileSync(file, JSON.stringify(secrets), { mode: 0o600 });
    console.log(`Secrets sent with this deploy: ${names.join(", ")}.`);
    return wrangler(["deploy", "--secrets-file", file], { capture: true });
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

/** Fails when the deployed Worker's database does not answer; warns when it cannot be asked. */
async function checkHealth(output) {
  // HEALTH_URL names the Worker's address when it is not the workers.dev one the deploy prints.
  const url = (process.env.HEALTH_URL || /https:\/\/[a-z0-9.-]+\.workers\.dev/i.exec(output)?.[0] || "").replace(/\/+$/, "");
  if (!url) return warn("The deploy printed no workers.dev address, so /health was not asked.");
  const attempts = Number(process.env.HEALTH_ATTEMPTS || 12);
  for (let attempt = 1; attempt <= attempts; attempt++) {
    let health = null;
    try {
      health = await (await fetch(`${url}/health`)).json();
    } catch {
      // a new address can take a minute or two to answer
    }
    if (health && typeof health === "object") {
      console.log(`${url}/health -> ${JSON.stringify(health)}`);
      if (!health.database) throw new Error(`${url}/health: the database does not answer.`);
      if (!health.ok) warn("The Worker is deployed, but not everything it needs is set: see /health above.");
      return;
    }
    if (attempt < attempts) await new Promise((resolve) => setTimeout(resolve, Number(process.env.HEALTH_WAIT_MS || 10000)));
  }
  warn(`${url}/health did not answer yet. Ask it again in a few minutes.`);
}

for (const name of ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"]) {
  if (!process.env[name]) throw new Error(`${name} is not set.`);
}
const worker = workerName();
if (!worker) throw new Error(`${CONFIG} does not name the Worker.`);
const id = databaseId();
writeDatabaseId(id);
console.log(`Database ${DATABASE}: ${id}`);
wrangler(["d1", "migrations", "apply", DATABASE, "--remote"]);
const output = deploy(await secretsToSend(worker));
process.stdout.write(output);
if (process.env.SKIP_HEALTH_CHECK !== "1") await checkHealth(output);
