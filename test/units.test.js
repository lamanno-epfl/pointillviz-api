// The small parts on their own: tokens, ORCID iDs and return addresses.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { fromBase64Url, hmacHex, sha256Base64Url, signToken, toBase64Url, verifyToken } from "../src/tokens.js";
import { isOrcidId } from "../src/auth.js";
import { allowedReturnUrl, isAllowedOrigin } from "../src/cors.js";

test("base64url goes there and back for every byte", () => {
  const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
  const text = toBase64Url(bytes);
  assert.equal(text, Buffer.from(bytes).toString("base64url"));
  assert.deepEqual(fromBase64Url(text), bytes);
  assert.deepEqual(fromBase64Url(""), new Uint8Array());
  for (const bad of ["a+b", "a/b", "a=b", "a b", null, 5, "é"]) assert.equal(fromBase64Url(bad), null);
});

test("a token is valid for its key, its type and its time only", async () => {
  const now = Date.UTC(2030, 0, 1);
  const token = await signToken("key", "session", { p: "github", id: "7" }, 60, now);
  assert.match(token, /^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
  const payload = await verifyToken("key", "session", token, now);
  assert.deepEqual(payload, { p: "github", id: "7", typ: "session", exp: now / 1000 + 60 });
  assert.ok(await verifyToken("key", "session", token, now + 59999));
  assert.equal(await verifyToken("key", "session", token, now + 60000), null);
  assert.equal(await verifyToken("other", "session", token, now), null);
  assert.equal(await verifyToken("key", "state", token, now), null);
  const [version, body, signature] = token.split(".");
  const forged = Buffer.from(JSON.stringify({ p: "github", id: "8", typ: "session", exp: now / 1000 + 60 })).toString("base64url");
  for (const bad of [`${version}.${forged}.${signature}`, `v2.${body}.${signature}`, `${version}.${body}`, `${version}.${body}.${signature}.x`,
    `${version}.${body}.${signature.slice(0, 42)}`, "", null, undefined, 5, {}, "x".repeat(5000)]) {
    assert.equal(await verifyToken("key", "session", bad, now), null);
  }
  // A caller cannot choose the type or the expiry through the data.
  const sneaky = await signToken("key", "code", { typ: "session", exp: 9e12 }, 60, now);
  assert.equal(await verifyToken("key", "session", sneaky, now), null);
  assert.equal(await verifyToken("key", "code", sneaky, now + 61000), null);
});

test("the hashes are the standard ones", async () => {
  assert.equal(await hmacHex("voter-key", "github:1001"), createHmac("sha256", "voter-key").update("github:1001").digest("hex"));
  assert.equal(await sha256Base64Url("a verifier"), createHash("sha256").update("a verifier").digest("base64url"));
});

test("an ORCID iD needs its form and its check character", () => {
  for (const good of ["0000-0002-1825-0097", "0000-0001-2345-6789", "0000-0002-9079-593X"]) assert.equal(isOrcidId(good), true, good);
  for (const bad of ["0000-0002-1825-0098", "0000-0002-9079-5930", "0000-0002-9079-593x", "0000000218250097", "https://orcid.org/0000-0002-1825-0097",
    " 0000-0002-1825-0097", "0000-0002-1825-009", "", null, undefined, 12]) {
    assert.equal(isOrcidId(bad), false, String(bad));
  }
});

test("origins and return addresses follow the list", () => {
  const env = { ALLOWED_ORIGINS: "https://store.pointillviz.com https://preview.pointillviz.com" };
  assert.equal(isAllowedOrigin(env, "https://store.pointillviz.com"), true);
  assert.equal(isAllowedOrigin(env, "https://preview.pointillviz.com"), true);
  assert.equal(isAllowedOrigin({}, "https://store.pointillviz.com"), true);   // the default list
  assert.equal(isAllowedOrigin({}, "https://preview.pointillviz.com"), false);
  for (const bad of ["https://store.pointillviz.com/", "https://STORE.pointillviz.com", "http://store.pointillviz.com", "", null, undefined]) {
    assert.equal(isAllowedOrigin(env, bad), false, String(bad));
  }
  assert.equal(allowedReturnUrl(env, "https://store.pointillviz.com/tools/x/?a=1#frag"), "https://store.pointillviz.com/tools/x/?a=1");
  assert.equal(allowedReturnUrl(env, "https://store.pointillviz.com"), "https://store.pointillviz.com/");
  for (const bad of ["https://user:pw@store.pointillviz.com/", "https://store.pointillviz.com@evil.example/", "//store.pointillviz.com/", "data:text/html,x",
    `https://store.pointillviz.com/${"x".repeat(1100)}`, null, 5]) {
    assert.equal(allowedReturnUrl(env, bad), null, String(bad));
  }
  const dev = { DEV: "1" };
  assert.equal(allowedReturnUrl(dev, "http://localhost:8090/publish/"), "http://localhost:8090/publish/");
  assert.equal(allowedReturnUrl({ DEV: "0" }, "http://localhost:8090/publish/"), null);
  assert.equal(allowedReturnUrl({}, "http://localhost:8090/publish/"), null);
});
