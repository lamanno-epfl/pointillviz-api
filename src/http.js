// JSON responses, errors and request bodies.

/** An error that the router answers with: a status, a short code and a sentence. */
export class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "X-Content-Type-Options": "nosniff", ...headers },
  });
}

export function errorResponse(error, headers = {}) {
  return json({ error: error.code, message: error.message }, error.status, { "Cache-Control": "no-store", ...headers });
}

/** A redirect that is never cached and passes no referrer on. */
export function redirect(location) {
  return new Response(null, {
    status: 302,
    headers: { Location: location, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" },
  });
}

const MAX_BODY_BYTES = 8192;

/** The request's body as a JSON object; anything else is a 400. */
export async function readJsonObject(request) {
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) throw new HttpError(413, "body_too_large", "The request body is too large.");
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new HttpError(400, "bad_json", "The request body must be JSON.");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(400, "bad_json", "The request body must be a JSON object.");
  }
  return body;
}

/** The secrets and settings named, or a 503 that says which are missing. */
export function requireConfig(env, names) {
  const missing = names.filter((name) => typeof env[name] !== "string" || env[name] === "");
  if (missing.length) {
    throw new HttpError(503, "not_configured", `This service is not configured yet: ${missing.join(", ")} missing.`);
  }
}
