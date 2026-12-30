import assert from "node:assert/strict";
import test from "node:test";
import { credentialKind } from "../src/code/places.js";

test("credentialKind recognises Continue, Windsurf, and Cursor MCP config stores", () => {
  assert.equal(credentialKind("~/.continue/config.json"), "AI client logins");
  assert.equal(credentialKind("/home/user/.windsurf/mcp_config.json"), "AI client logins");
  assert.equal(credentialKind("~/.cursor/mcp.json"), "AI client logins");
});
