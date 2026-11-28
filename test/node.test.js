// The Worker's behaviour with its fetch handler called in this process.

import { defineSuite } from "./support/scenarios.js";
import { nodeHarness } from "./support/harness.js";

defineSuite("in Node", nodeHarness);
