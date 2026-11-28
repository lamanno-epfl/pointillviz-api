// Two ways to run the Worker against the mock providers, behind one interface:
//
//   nodeHarness     calls the Worker's fetch handler in this process, with the D1
//                   stand-in of d1.js and a stub of fetch;
//   workerdHarness  runs the Worker in workerd through Miniflare, with Miniflare's own
//                   D1 and every outbound request handed to the mock.
//
// A harness has: env (the bindings), mock, request(path, options), rows(sql, ...params)
// and close().

import { readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { D1Database, statementsOf } from "./d1.js";
import { HOSTS, REPO, SECRETS, createMock } from "./mock.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const API = "https://api.test";
export const STORE = "https://store.pointillviz.com";

let serial = 0;

/** The bindings of a fully configured Worker; `overrides` change or (with undefined) remove some. */
export function bindings(overrides = {}) {
  const env = {
    ALLOWED_ORIGINS: STORE,
    GH_CLIENT_ID: "github-client-id",
    GH_CLIENT_SECRET: SECRETS.github,
    ORCID_CLIENT_ID: "APP-ORCIDCLIENTID",
    ORCID_CLIENT_SECRET: SECRETS.orcid,
    SESSION_KEY: "session-key-for-tests-0123456789abcdef",
    VOTER_KEY: "voter-key-for-tests-fedcba9876543210",
    GITHUB_OAUTH_BASE: HOSTS.github,
    GITHUB_API_BASE: HOSTS.githubApi,
    ORCID_BASE: HOSTS.orcid,
    // A path of its own, so that no harness reads the ids another one kept.
    REGISTRY_INDEX_URL: `${HOSTS.registry}/${++serial}/index.json`,
    REGISTRY_REPO: REPO,
    ...overrides,
  };
  for (const key of Object.keys(env)) if (env[key] === undefined) delete env[key];
  return env;
}

// Every migration, in the order of their names.
async function migrations() {
  const folder = path.join(ROOT, "migrations");
  const statements = [];
  for (const name of (await readdir(folder)).filter((file) => file.endsWith(".sql")).sort()) {
    statements.push(...statementsOf(await readFile(path.join(folder, name), "utf8")));
  }
  return statements;
}

function requestInit({ method = "GET", token, origin, json, headers = {} } = {}) {
  const init = { method, headers: { ...headers }, redirect: "manual" };
  if (token) init.headers.Authorization = `Bearer ${token}`;
  if (origin) init.headers.Origin = origin;
  if (json !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = typeof json === "string" ? json : JSON.stringify(json);
  }
  return init;
}

async function answer(response) {
  const text = await response.text();
  let body = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { status: response.status, headers: response.headers, body, location: response.headers.get("Location") };
}

// In this process the Worker's outbound requests go through the global fetch. One stub
// serves every Node harness: it hands a request to the mock of the harness whose
// request is being answered (the tests make one request at a time).
const realFetch = globalThis.fetch;
let answering = null;
let open = 0;

async function stubbedFetch(input, init) {
  const request = new Request(input, init);
  const reply = answering && (await answering.handle(request.method, request.url, Object.fromEntries(request.headers), await request.text()));
  if (!reply) throw new Error(`unexpected outbound request to ${request.url}`);
  return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { "Content-Type": "application/json" } });
}

export async function nodeHarness(overrides) {
  const { default: worker } = await import(path.join(ROOT, "src", "index.js"));
  const mock = createMock();
  const db = new D1Database();
  for (const statement of await migrations()) await db.prepare(statement).run();
  const env = { ...bindings(overrides), DB: db };
  if (open++ === 0) globalThis.fetch = stubbedFetch;
  return {
    kind: "node",
    env,
    mock,
    request: async (pathname, options) => {
      answering = mock;
      // What the Worker hands to waitUntil is finished before the request counts as answered.
      const later = [];
      try {
        const answered = await answer(await worker.fetch(new Request(API + pathname, requestInit(options)), env, { waitUntil: (work) => later.push(work) }));
        await Promise.allSettled(later);
        return answered;
      } finally {
        answering = null;
      }
    },
    rows: async (sql, ...params) => (await db.prepare(sql).bind(...params).all()).results,
    close: async () => {
      if (--open === 0) globalThis.fetch = realFetch;
      db.close();
    },
  };
}

export async function workerdHarness(overrides) {
  const { Miniflare, Response: MiniflareResponse, convertV4MiniflareOptions } = await import("miniflare");
  const mock = createMock();
  const env = bindings(overrides);
  // Written in the options of Miniflare 4; Miniflare 5 takes them through its converter.
  const sources = (await readdir(path.join(ROOT, "src"))).filter((name) => name.endsWith(".js"));
  const options = {
    // Every file of src/ as an ES module, the entry first.
    modules: ["index.js", ...sources.filter((name) => name !== "index.js").sort()].map((name) => ({
      type: "ESModule",
      path: path.join(ROOT, "src", name),
    })),
    modulesRoot: ROOT,
    compatibilityDate: "2026-11-01",
    d1Databases: { DB: "pointillviz-test" },
    bindings: env,
    outboundService: async (request) => {
      const reply = await mock.handle(request.method, request.url, Object.fromEntries(request.headers), await request.text());
      if (!reply) return new MiniflareResponse(`unexpected outbound request to ${request.url}`, { status: 599 });
      return new MiniflareResponse(JSON.stringify(reply.body), { status: reply.status, headers: { "Content-Type": "application/json" } });
    },
  };
  const miniflare = new Miniflare(convertV4MiniflareOptions ? convertV4MiniflareOptions(options) : options);
  const db = await miniflare.getD1Database("DB");
  for (const statement of await migrations()) await db.prepare(statement).run();
  return {
    kind: "workerd",
    env,
    mock,
    request: async (pathname, options) => answer(await miniflare.dispatchFetch(API + pathname, requestInit(options))),
    rows: async (sql, ...params) => (await db.prepare(sql).bind(...params).all()).results,
    close: () => miniflare.dispose(),
  };
}
