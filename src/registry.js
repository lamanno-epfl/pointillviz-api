// Which tools exist: the ids of the registry's index, kept for a few minutes.

import { HttpError } from "./http.js";

const DEFAULT_INDEX_URL = "https://raw.githubusercontent.com/lamanno-epfl/pointillviz-registry/main/index.json";
const KEEP_MS = 5 * 60 * 1000;
// 3 to 50 characters: lower-case letters, digits and hyphens, a letter first, no hyphen last.
const TOOL_ID = /^[a-z][a-z0-9-]{1,48}[a-z0-9]$/;

let kept = { url: null, at: 0, ids: null };

async function toolIds(env) {
  const url = env.REGISTRY_INDEX_URL || DEFAULT_INDEX_URL;
  const now = Date.now();
  if (kept.ids && kept.url === url && now - kept.at < KEEP_MS) return kept.ids;
  try {
    const answered = await fetch(url, { headers: { Accept: "application/json" } });
    if (!answered.ok) throw new Error(`the registry answered ${answered.status}`);
    const index = await answered.json();
    if (!index || !Array.isArray(index.tools)) throw new Error("the registry's index lists no tools");
    const ids = new Set(index.tools.map((tool) => tool && tool.id).filter((id) => typeof id === "string"));
    kept = { url, at: now, ids };
    return ids;
  } catch {
    // The ids read last stand in while the registry cannot be reached.
    if (kept.ids && kept.url === url) return kept.ids;
    throw new HttpError(503, "registry_unavailable", "The tool registry cannot be reached right now. Try again in a moment.");
  }
}

/** The id itself when the registry lists it; a 404 otherwise. */
export async function requireTool(env, id) {
  if (!TOOL_ID.test(id) || !(await toolIds(env)).has(id)) {
    throw new HttpError(404, "unknown_tool", "The Tool Store has no tool with this id.");
  }
  return id;
}
