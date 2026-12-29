import assert from "node:assert/strict";
import test from "node:test";
import { credentialKind } from "../src/code/places.js";

test("credentialKind recognises .claude.json and .opencode/auth.json as AI client logins", () => {
  assert.equal(credentialKind("~/.claude.json"), "AI client logins");
  assert.equal(credentialKind("/home/user/.opencode/auth.json"), "AI client logins");
});
