// The same behaviour with the Worker running in workerd (through Miniflare, which
// Wrangler installs), on Miniflare's own D1. Where workerd cannot start, the suite is
// skipped, or fails when REQUIRE_WORKERD is 1 (set where the Worker is deployed from).

import { test } from "node:test";
import assert from "node:assert/strict";
import { defineSuite } from "./support/scenarios.js";
import { workerdHarness } from "./support/harness.js";

let unavailable = null;
try {
  const probe = await workerdHarness();
  await probe.request("/health");
  await probe.close();
} catch (error) {
  unavailable = `workerd did not start here: ${String(error && error.message).split("\n")[0]}`;
}

if (!unavailable) defineSuite("in workerd", workerdHarness);
else if (process.env.REQUIRE_WORKERD === "1") test("in workerd", () => assert.fail(unavailable));
else test("in workerd", { skip: unavailable }, () => {});
