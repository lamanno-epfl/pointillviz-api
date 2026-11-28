#!/usr/bin/env node
// Wrangler, as far as scripts/deploy.mjs uses it: every call is recorded in the JSON
// file FAKE_STATE names, which also says what this "account" holds.

import { readFileSync, statSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const file = process.env.FAKE_STATE;
const state = JSON.parse(readFileSync(file, "utf8"));
state.calls.push(args);
const save = () => writeFileSync(file, JSON.stringify(state));
const head = args.slice(0, 2).join(" ");

if (head === "d1 list" && args.includes("--json")) {
  console.log(JSON.stringify(state.databases, null, 2));
} else if (head === "d1 create") {
  state.databases.push({ uuid: "11111111-2222-3333-4444-555555555555", name: args[2], created_flags: args.slice(3) });
  console.log(`Successfully created DB '${args[2]}' [binding = "DB"]`);
} else if (head === "d1 migrations" && args[2] === "apply" && args.includes("--remote")) {
  state.migrated = args[3];
  console.log("Migrations applied [ok]");
} else if (head === "d1 execute" && args.includes("--json") && args.includes("--remote")) {
  console.log(JSON.stringify([{ results: [{ n: state.votes }], success: true, meta: {} }]));
} else if (args[0] === "deploy") {
  const at = args.indexOf("--secrets-file");
  const sent = at === -1 ? {} : JSON.parse(readFileSync(args[at + 1], "utf8"));
  state.deploys.push({
    secrets: sent,
    fileMode: at === -1 ? null : (statSync(args[at + 1]).mode & 0o777).toString(8),
    filePath: at === -1 ? null : args[at + 1],
    databaseId: /^database_id = "(.*)"$/m.exec(readFileSync("wrangler.toml", "utf8"))[1],
  });
  console.log("Uploaded pointillviz-api [WARNING] nothing\nDeployed pointillviz-api triggers\n  https://pointillviz-api.example.workers.dev");
} else {
  console.error(`fake wrangler: unexpected arguments ${JSON.stringify(args)}`);
  save();
  process.exit(1);
}
save();
