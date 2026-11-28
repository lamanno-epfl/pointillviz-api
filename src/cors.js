// Which sites may call this service from a browser, and where a sign-in may return to.
//
// Both follow one list: ALLOWED_ORIGINS (origins separated by commas or spaces). With
// DEV set to "1", any port of http://localhost and http://127.0.0.1 is allowed too,
// for a store served from a developer's own computer.

import { HttpError, errorResponse } from "./http.js";

const DEFAULT_ORIGINS = ["https://store.pointillviz.com"];

function listedOrigins(env) {
  const listed = String(env.ALLOWED_ORIGINS || "").split(/[\s,]+/).filter(Boolean);
  return listed.length ? listed : DEFAULT_ORIGINS;
}

export function isAllowedOrigin(env, origin) {
  if (typeof origin !== "string" || !origin) return false;
  if (listedOrigins(env).includes(origin)) return true;
  if (String(env.DEV || "") !== "1") return false;
  try {
    const url = new URL(origin);
    return url.origin === origin && url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
  } catch {
    return false;
  }
}

/** The headers that let an allowed origin read a response. */
export function corsHeaders(env, request) {
  const origin = request.headers.get("Origin");
  const headers = { Vary: "Origin" };
  if (isAllowedOrigin(env, origin)) headers["Access-Control-Allow-Origin"] = origin;
  return headers;
}

export function preflight(env, request) {
  const origin = request.headers.get("Origin");
  if (!isAllowedOrigin(env, origin)) {
    return errorResponse(new HttpError(403, "origin_not_allowed", "This origin may not call the service."), { Vary: "Origin" });
  }
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, PUT, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Max-Age": "86400",
      Vary: "Origin",
    },
  });
}

/** A return address on an allowed origin, without its fragment; null for any other. */
export function allowedReturnUrl(env, value) {
  if (typeof value !== "string" || !value || value.length > 1024) return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (!isAllowedOrigin(env, url.origin) || url.username || url.password) return null;
  url.hash = "";
  return url.toString();
}
