import { Look } from "./code/commands.js";
import { BUNDLE_SIZE, FlowEvent, FlowResult, L } from "./code/flow.js";
import { hostOf, isBinaryHost, isCollector, isHomeOf, isKnownInstaller, isLoginHome, isModuleCdn, isPublicIp } from "./code/places.js";
import { badDestination, readShell, ShellSign } from "./code/shell.js";
import { TextSign } from "./code/text.js";
import { withoutLogins } from "./logins.js";
import { Level, RuleId } from "./types.js";

export interface RuleInfo {
  id: RuleId;
  title: string;
  looksFor: string;
}

export const RULES: RuleInfo[] = [
  { id: "SA-001", title: "Runs code at install time", looksFor: "install hooks, setup.py, binding.gyp and .pth files that download and run something, or hide what they run" },
  { id: "SA-002", title: "Hidden payload", looksFor: "text that is decoded or downloaded and then executed, code pushed out of view, invisible characters, machine-obfuscated code" },
  { id: "SA-003", title: "Sends secrets out", looksFor: "environment variables, SSH and cloud keys, browser data or wallets that end up in a network request" },
  { id: "SA-004", title: "Spreads itself", looksFor: "code that copies itself, edits other installed packages or publishes packages (always a notice)" },
  { id: "SA-005", title: "Suspicious network use", looksFor: "bare IP addresses, generated host names, data-drop services, other registries, remote shells" },
  { id: "SA-006", title: "Odd package metadata", looksFor: "lookalike names, a new publisher, version jumps, install hooks or lost provenance that earlier releases did not have" },
  { id: "SA-007", title: "Fake agent skill", looksFor: "a skill name imitating a well-known skill, install counts that do not fit the skill's age, or code a skill runs by itself at install time" }
];

/** A finding before it is tied to a file and a line. */
export interface Hit {
  rule: RuleId;
  level: Level;
  title: string;
  at: number;
  message: string;
  why: string;
  mayBeFine: string;
  /** All that this command does with the download. Whether that is harmless depends on the rest of the package. */
  look?: Look;
  /** The scripts that get it as data. */
  scripts?: string[];
  /** That holds unless another file calls one of these functions of this file. */
  callers?: string[];
}

/** The same hit for a file that is only shown in an editor. */
export function onlyShown({ look: _, callers: __, scripts: ___, ...hit }: Hit): Hit {
  return {
    ...hit,
    level: "notice",
    title: "Opens a downloaded file in an editor",
    message: "Saves a file from the network and opens it in your editor.",
    why: "An editor shows the text and does not run it, but what it holds is not in the package.",
    mayBeFine: "Tools that let you edit an answer or a template before they use it work like this."
  };
}

export interface CodeContext {
  /** Why this code runs at install time, when it does. */
  install?: string;
  /** Only used by a file that the install hook runs. */
  indirect?: boolean;
  /** Runs every time Python starts. */
  startup?: boolean;
  /** Length of the file. */
  size?: number;
}

const NEAR = 3000;

interface Addresses {
  urls: string[];
  /** The first bad one, if any. */
  bad: string | undefined;
  /** One of them is where programs are published. */
  binaries: boolean;
}
const addresses = new WeakMap<FlowResult, Addresses>();

/** What a file's addresses say is the same for each finding in it. */
function addressesOf(flow: FlowResult): Addresses {
  let known = addresses.get(flow);
  if (!known) {
    const urls = flow.urls.map((u) => u.url);
    addresses.set(flow, (known = { urls, bad: badDestination(urls), binaries: urls.some(isBinaryHost) }));
  }
  return known;
}

const hooks = new WeakMap<FlowResult, Set<number>>();

/** Where a file saves a git hook. */
function hooksOf(flow: FlowResult): Set<number> {
  let known = hooks.get(flow);
  if (!known) hooks.set(flow, (known = new Set(flow.events.filter((e) => e.kind === "hook").map((e) => e.at))));
  return known;
}

/**
 * In a bundle of many libraries, two things in the same file can be strangers to
 * each other. Code that stands next to a network call is not: padding a file
 * with filler does not make it a bundle.
 */
function inBundle(context: CodeContext, flow?: FlowResult, at = 0): boolean {
  return (context.size ?? 0) > BUNDLE_SIZE && !flow?.networkAt.some((n) => Math.abs(n - at) < NEAR);
}

const INSTALL_WHY = "Install-time code runs with your full rights before you have looked at anything, and it is the most common way malicious packages start.";

// ---- Shell commands --------------------------------------------------------

export function shellHits(signs: ShellSign[], at: number, where: "install" | "code" | "script"): Hit[] {
  const during = where === "install" ? "at install time" : where === "code" ? "from its code" : "in a script it ships";
  const hits: Hit[] = [];
  const add = (rule: RuleId, level: Level, title: string, message: string, why: string, mayBeFine: string) => hits.push({ rule, level, title, at, message, why, mayBeFine });
  // A script nobody runs at install time is most often a developer's own setup helper.
  const weigh = (install: Level, code: Level, script: Level): Level => (where === "install" ? install : where === "code" ? code : script);
  for (const s of signs) {
    switch (s.kind) {
      case "pipe-to-shell":
        add(
          "SA-001",
          s.known ? weigh("critical", "medium", "notice") : weigh("critical", "high", "notice"),
          "Pipes a download into a shell",
          `Downloads a script and runs it straight away, ${during}.`,
          "Whoever controls that address decides what runs on your machine, and can change it after the package was reviewed.",
          "Setup helpers sometimes install a well-known tool this way. A library has no reason to."
        );
        break;
      case "download-and-run":
        add("SA-001", weigh("critical", "high", "notice"), "Downloads a file and runs it", `Saves a file from the network and then runs it, ${during}.`, INSTALL_WHY, "Wrappers around native tools fetch their binary this way. Check the address and whether a checksum is verified.");
        break;
      case "download-as-hook":
        hits.push(hookHit(at, weigh("critical", "medium", "notice"), undefined, `, ${during}`));
        break;
      case "encoded-command":
        add("SA-002", weigh("critical", "critical", "high"), "Runs an encoded command", `Decodes a command and runs it, ${during}.`, "Encoding a command has one practical effect: people who read the file cannot see what it does.", "PowerShell wrappers sometimes encode a command to avoid quoting problems. Decode it and read it.");
        break;
      case "reverse-shell":
        add("SA-005", "critical", "Opens a remote shell", `Connects a shell to a network address, ${during}.`, "This hands control of the machine to whoever listens at the other end.", "Only security training material and network tools have a use for this.");
        break;
      case "sends-secrets":
        add("SA-003", "critical", "Sends secrets with a command", `A command reads ${s.what} and sends it over the network, ${during}.`, "Keys that leave the machine can be used by anyone who receives them.", "Hard to explain in a package. Treat it as hostile until you know better.");
        break;
      case "sends-one-secret":
        add(
          "SA-003",
          s.bad ? "critical" : weigh("high", "notice", "notice"),
          "Sends a named secret with a command",
          `A command puts $${s.name} into a request, ${during}.`,
          "Keys that leave the machine can be used by anyone who receives them. Installing a package needs none.",
          "Some services take their key in the address. That belongs in a program you start, not in an install step."
        );
        break;
      case "names-machine":
        add(
          "SA-003",
          s.bad ? "high" : weigh(s.dns ? "high" : "medium", "notice", "notice"),
          "Reports your machine",
          `A command sends your user or host name out${s.dns ? " in a DNS lookup" : ""}, ${during}.`,
          "This is how someone checks which companies installed a planted package before the real attack.",
          "Install statistics work like this. A package that collects them should say so."
        );
        break;
      case "installs-from-url":
        add(
          "SA-001",
          weigh(isBinaryHost(s.url) && !/^http:/i.test(s.url) ? "medium" : "high", "notice", "notice"),
          "Installs a package from a plain web address",
          `Installs ${withoutLogins(s.url).slice(0, 200)}, ${during}.`,
          "That package skips the registry, can change at any time, and runs its own install scripts.",
          "Teams sometimes install a patched build this way."
        );
        break;
      case "publishes":
        add("SA-004", "notice", "Publishes packages", `Runs a publish command, ${during}.`, "Self-spreading packages use the victim's login to publish infected versions of the victim's own packages.", "Release tools do this for a living, and maintainers often ship their own release script.");
        break;
      case "other-registry":
        add("SA-005", "notice", "Uses another package registry", `Installs from ${hostOf(s.url) ?? s.url} and not from the usual registry, ${during}.`, "Packages from another registry have not passed the checks of the usual one.", "Companies run their own registries and mirrors.");
        break;
    }
  }
  return hits;
}

/** A `.sh`, `.ps1` or `.bat` file, read line by line. */
export function shellFileHits(source: string, context: CodeContext): Hit[] {
  const hits: Hit[] = [];
  let at = 0;
  for (const line of source.split("\n")) {
    // What a script prints is not what it runs. A second command on the same line is.
    const runs = line.replace(/^\s*(?:echo|Write-Host|printf)\b(?:"(?:[^"\\]|\\.)*"|'[^']*'|[^;&|"'])*/i, "");
    if (runs !== "" && !/^\s*(#|::|rem\b)/i.test(line)) hits.push(...shellHits(readShell(runs), at, context.install ? "install" : "script"));
    at += line.length + 1;
  }
  // Saving on one line and running on the next is the usual form, so read the file as a whole too.
  if (!hits.some((h) => h.rule === "SA-001")) {
    const body = source.split("\n").map((l) => (/^\s*#/.test(l) ? "" : l)).join("\n");
    const sign = readShell(body).find((s) => s.kind === "download-and-run" || s.kind === "download-as-hook");
    if (sign) hits.push(...shellHits([sign], Math.max(0, body.search(/\b(curl|wget|iwr|Invoke-WebRequest)\b/i)), context.install ? "install" : "script"));
  }
  return hits;
}

// ---- Characters ------------------------------------------------------------

export function textHits(signs: TextSign[], context: CodeContext): Hit[] {
  return signs.map((s): Hit => {
    switch (s.kind) {
      case "pushed-out-of-view":
        return {
          rule: "SA-002",
          level: "high",
          title: "Code pushed out of view",
          at: s.at,
          message: `${s.columns} blank columns, and then more code on the same line.`,
          why: "In an editor or a diff the line looks finished, so the code at the far right goes unseen.",
          mayBeFine: "Rarely, a generator pads lines this wide. Read what stands at the end."
        };
      case "invisible-data":
        return {
          rule: "SA-002",
          level: "high",
          title: "Data written in invisible characters",
          at: s.at,
          message: `${s.count} characters in a row that no editor shows.`,
          why: "Invisible characters can spell out a whole program, which is how self-spreading editor extensions hid theirs.",
          mayBeFine: "Test data for text-handling libraries can hold runs like this. Code that decodes them should not."
        };
      case "reordered-text":
        return {
          rule: "SA-002",
          level: "notice",
          title: "Characters that reorder text",
          at: s.at,
          message: "Holds a control character that makes text display in another order than it is stored.",
          why: "It can make a line of code read differently from what runs.",
          mayBeFine: "Normal in libraries that handle Arabic or Hebrew text."
        };
      case "hiding-encoding":
        return {
          rule: "SA-002",
          level: context.install ? "critical" : "high",
          title: "Source file in an encoding that hides code",
          at: s.at,
          message: `Tells Python to read the file as ${s.codec}, so what runs is not what the file shows.`,
          why: "In this encoding a comment can hold live code, or ordinary letters can stand for others.",
          mayBeFine: "Tests of Python's own encodings use this. A package has no reason to."
        };
      case "symbols-only":
        return {
          rule: "SA-002",
          level: context.install ? "critical" : "high",
          title: "Program written in punctuation",
          at: s.at,
          message: `${s.length} brackets and signs in a row, which JavaScript reads as a program.`,
          why: "This trick has no other use than hiding what the code does.",
          mayBeFine: "Test data for parsers can look like this."
        };
      case "swaps-wallet-address":
        return {
          rule: "SA-003",
          level: inBundle(context) ? "notice" : "high",
          title: "Can swap a copied wallet address",
          at: s.at,
          message: "Reads the clipboard, writes to it, and holds a cryptocurrency address of its own.",
          why: "Malware waits for you to copy an address and puts its own in place, so your payment goes to someone else.",
          mayBeFine: "A wallet with a copy button and an example address has the same parts."
        };
      case "obfuscated":
        return {
          rule: "SA-002",
          level: context.install ? "critical" : "high",
          title: "Machine-obfuscated code",
          at: s.at,
          message: `${s.names} names in the _0x… style that obfuscation tools produce${context.install ? ", in code that runs at install time" : ""}.`,
          why: "Minifying makes code small. This makes it unreadable, and most npm malware is run through such a tool.",
          mayBeFine: "Some commercial SDKs protect their code this way. An open-source package has no reason to."
        };
    }
  });
}

// ---- Data flow -------------------------------------------------------------

const LEAKS = L.ENV | L.DUMP | L.CRED;

export function flowHits(flow: FlowResult, context: CodeContext): Hit[] {
  const hits: Hit[] = [];
  const install = context.install !== undefined;
  const when = context.startup ? "every time Python starts" : install ? "at install time" : undefined;
  const add = (h: Hit) => hits.push(h);

  for (const e of flow.events) {
    switch (e.kind) {
      case "eval":
        add(evalHit(e, when, flow, inBundle(context)));
        break;
      case "exec":
        execHits(e, flow, context, when).forEach(add);
        break;
      case "load":
        if (e.mask & L.PLANTED) {
          add(plantedHit(e.at, when));
          break;
        }
        if (e.url !== undefined) {
          const usual = isModuleCdn(e.url) || isBinaryHost(e.url);
          add({
            rule: "SA-002",
            level: install ? "high" : usual ? "notice" : "medium",
            title: "Loads code from a web address",
            at: e.at,
            message: `Imports ${withoutLogins(e.url).slice(0, 200)}${when ? `, ${when}` : ""}.`,
            why: "The code that runs is not in the package, and whoever holds that address can change it.",
            mayBeFine: "Web pages load modules from public CDNs like this."
          });
          break;
        }
        add({
          rule: "SA-002",
          level: install ? "high" : inBundle(context, flow, e.at) ? "notice" : "medium",
          title: "Loads code it downloaded",
          at: e.at,
          message: `Loads a module from a file that came from the network${when ? `, ${when}` : ""}.`,
          why: "The code that runs is not in the package, so reviewing the package does not cover it.",
          mayBeFine: "Plugin managers and tools with optional parts work like this."
        });
        break;
      case "hook":
        if (e.mask & (L.DROPPED | L.FETCHED)) {
          const { bad } = addressesOf(flow);
          add(hookHit(e.at, bad ? "critical" : when ? "high" : "medium", bad, when ? `, ${when}` : ""));
        } else {
          add({
            rule: "SA-002",
            level: when ? "critical" : "high",
            title: "Unpacks a hidden program as a git hook",
            at: e.at,
            message: `Decodes data shipped in the package and saves it as a git hook${when ? `, ${when}` : ""}.`,
            why: "Git starts its hooks by itself, for example at the next commit. Encoding one keeps people from seeing what it does.",
            mayBeFine: "Hard to explain in honest code: a hook is a short script and can be written out."
          });
        }
        break;
      case "send": {
        const hit = sendHit(e, flow, context, when);
        if (hit) add(hit);
        break;
      }
      case "remote-shell":
        // Without a program to hand the connection to, this only moves file descriptors around.
        if (install || flow.opensProcess.length > 0) shellHits([{ kind: "reverse-shell" }], e.at, install ? "install" : "code").forEach(add);
        break;
      case "random-host":
        add({
          rule: "SA-005",
          level: "notice",
          title: "Makes up a host name",
          at: e.at,
          message: `Builds the host it connects to from the time or a random value: ${e.url}`,
          why: "Malware generates host names so that blocking one address does not stop it.",
          mayBeFine: "Load balancing across numbered servers looks the same."
        });
        break;
      case "ip":
        add(ipHit(e.host, e.at));
        break;
      case "copies-self":
        add({
          rule: "SA-004",
          level: "notice",
          title: "Copies itself",
          at: e.at,
          message: "Reads its own file and writes it somewhere else.",
          why: "A program that spreads has to do this.",
          mayBeFine: "Installers, single-file tools and code generators copy themselves too. This is a hint, not a verdict."
        });
        break;
      case "edits-packages":
        add({
          rule: "SA-004",
          level: "notice",
          title: "Writes into another package",
          at: e.at,
          message: `Writes to ${e.path}`,
          why: "Changing a package that is already installed is a way to stay after this one is removed.",
          mayBeFine: "Patch tools and code generators such as ORMs do this openly."
        });
        break;
      case "disguised":
        add({
          rule: "SA-002",
          level: e.encoded ? "high" : "medium",
          title: "Hides which function it calls",
          at: e.at,
          message: `Spells "${e.name}" ${e.encoded ? "in encoded form" : "in pieces"} before using it.`,
          why: "The name is only hidden from people and scanners. The computer sees the same thing either way.",
          mayBeFine: e.encoded ? "Hard to explain in honest code." : "A few libraries split a module name so that bundlers leave it alone."
        });
        break;
      case "nested":
        break;
    }
  }
  if (flow.disguised) {
    add({
      rule: "SA-002",
      level: install ? "critical" : "high",
      title: "Names written in look-alike letters",
      at: flow.disguised.at,
      message: `Writes "${flow.disguised.name}" in special letters that Python reads as the plain ones.`,
      why: "A search for the word finds nothing, and the code still runs.",
      mayBeFine: "Rarely, code copied from a styled document keeps such letters."
    });
  }
  for (const { url, at } of flow.urls) {
    const host = hostOf(url);
    if (host && isPublicIp(host)) add(ipHit(host, at));
    else if (isCollector(url)) {
      add({
        rule: "SA-005",
        level: "notice",
        title: "Names a data-drop service",
        at,
        message: `Mentions ${host}, a service that accepts data from anyone.`,
        why: "Stolen data is usually sent to services like this, because they need no server and leave no name.",
        mayBeFine: "Notification and tunnel features use the same services on purpose."
      });
    }
  }
  if (install && !hits.some((h) => h.rule === "SA-001")) installDownload(flow, context, when as string).forEach(add);
  if (flow.credentialKinds.length >= 3 && flow.networkCalls > 0 && !hits.some((h) => h.rule === "SA-003" && h.level !== "notice")) {
    add({
      rule: "SA-003",
      level: inBundle(context) ? "notice" : "high",
      title: "Collects many kinds of credentials",
      at: flow.credentialKinds[0].at,
      message: `Names ${flow.credentialKinds.length} kinds of stored secrets (${flow.credentialKinds.map((k) => k.kind).join(", ")}) in a file that also uses the network.`,
      why: "One tool needs one login. Going through all of them is what a credential thief does. The path from one to the other was not traced.",
      mayBeFine: "Security scanners and backup tools list the same places."
    });
  }
  return hits;
}

function ipHit(host: string, at: number): Hit {
  return {
    rule: "SA-005",
    level: "notice",
    title: "Connects to a bare IP address",
    at,
    message: `Uses the address ${host} and not a host name.`,
    why: "Services people rely on have names. A bare address is quick to set up and hard to trace to an owner.",
    mayBeFine: "Examples, test data and lab equipment use bare addresses."
  };
}

function evalHit(e: Extract<FlowEvent, { kind: "eval" }>, when: string | undefined, flow: FlowResult, bundle: boolean): Hit {
  const remote = (e.mask & L.REMOTE) !== 0;
  const decoded = (e.mask & L.DECODED) !== 0;
  const packed = (e.mask & L.PAYLOAD) !== 0;
  if (remote) {
    return {
      rule: "SA-002",
      // In a large bundle, decoding is likely to belong to some other library in it.
      level: when || (decoded && !bundle) || addressesOf(flow).bad ? "critical" : "high",
      title: "Runs code it gets from the network",
      at: e.at,
      message: `Passes ${decoded ? "decoded " : ""}data from a network response to ${e.sink}${when ? `, ${when}` : ""}.`,
      why: "The code that runs is not in the package. Its author can serve something harmless to reviewers and something else to you.",
      mayBeFine: "Remote-control and notebook tools run code they receive by design, and say so."
    };
  }
  return {
    rule: "SA-002",
    // Node offers this class only behind a flag, so a test runner that loads `data:` modules can use it and malware cannot.
    level: packed || when ? "critical" : e.sink === "vm.SourceTextModule" ? "notice" : "high",
    title: packed ? "Decodes a hidden program and runs it" : "Runs decoded text as code",
    at: e.at,
    message: `${packed ? "Text shipped in the package" : "Encoded data"} is decoded and passed to ${e.sink}${when ? `, ${when}` : ""}.`,
    why: "Encoding code has one practical effect: people who read the package cannot see what it does.",
    mayBeFine: packed ? "Some bundlers embed a worker or a polyfill like this. Decode it and read it." : "Tools that run code sent to them often receive it encoded."
  };
}

function hookHit(at: number, level: Level, bad: string | undefined, when: string): Hit {
  return {
    rule: "SA-001",
    level,
    title: "Saves a download as a git hook",
    at,
    message: `Saves a file from the network${bad ? ` (${bad})` : ""} as a git hook${when}.`,
    why: "Git starts its hooks by itself, for example at the next commit. What runs then is not in the package.",
    mayBeFine: "Tools that set up a repository fetch a shared hook this way. Check the address, and read the hook."
  };
}

function plantedHit(at: number, when: string | undefined): Hit {
  return {
    rule: "SA-002",
    level: when ? "critical" : "high",
    title: "Unpacks a hidden program and runs it",
    at,
    message: `Decodes data shipped in the package, saves it as a file and runs that file${when ? `, ${when}` : ""}.`,
    why: "A program that a package needs can simply be a file in the package. Encoding it keeps people and scanners from seeing it.",
    mayBeFine: "Single-file tools sometimes carry a helper program this way."
  };
}

function execHits(e: Extract<FlowEvent, { kind: "exec" }>, flow: FlowResult, context: CodeContext, when: string | undefined): Hit[] {
  // The same hook is found by following the file as well.
  const signs = e.signs.some((s) => s.kind === "download-as-hook") && hooksOf(flow).has(e.at) ? e.signs.filter((s) => s.kind !== "download-as-hook") : e.signs;
  const hits = shellHits(signs, e.at, context.install ? "install" : "code");
  if (e.mask & L.PAYLOAD && (e.steered || e.encoded)) {
    hits.push({
      rule: "SA-002",
      level: "critical",
      title: "Runs an encoded command",
      at: e.at,
      message: `Decodes text shipped in the package and runs it as a command${when ? `, ${when}` : ""}.`,
      why: "Encoding a command has one practical effect: people who read the package cannot see what it does.",
      mayBeFine: "Hard to explain in honest code. Decode it and read it."
    });
  } else if (e.mask & L.PLANTED) {
    hits.push(plantedHit(e.at, when));
  } else if (e.mask & L.DROPPED) {
    const { bad, binaries } = addressesOf(flow);
    const expected = binaries && !bad;
    hits.push({
      rule: "SA-001",
      level: bad ? "critical" : expected ? "notice" : when ? "high" : "medium",
      title: "Downloads a file and runs it",
      at: e.at,
      message: `Saves a file from the network${bad ? ` (${bad})` : ""} and runs it${when ? `, ${when}` : ""}.`,
      why: "What runs is not in the package, so reviewing the package does not cover it.",
      mayBeFine: "Wrappers around native tools fetch their binary this way. Check the address and whether a checksum is verified.",
      ...(e.look ? { look: e.look, ...(e.callers ? { callers: e.callers } : {}), ...(e.scripts ? { scripts: e.scripts } : {}) } : {})
    });
  }
  // A helper can be handed a downloaded file in one call and a command from the network in another.
  if (e.mask & L.REMOTE && e.steered && e.shell && !(e.mask & (L.PAYLOAD | L.PLANTED))) {
    hits.push({
      rule: "SA-005",
      level: inBundle(context, flow, e.at) ? "notice" : "high",
      title: "Takes commands from the network",
      at: e.at,
      message: `Runs a command that came from a network response${when ? `, ${when}` : ""}.`,
      why: "Whoever answers that request can run anything on your machine.",
      mayBeFine: "Remote administration tools do this by design, and say so."
    });
  }
  if (context.startup && hits.length === 0) {
    hits.push({
      rule: "SA-001",
      level: "high",
      title: "Starts a program whenever Python starts",
      at: e.at,
      message: "A .pth file starts another program, in every Python process, whether or not this package is imported.",
      why: "It keeps running after you stop using the package, and nothing on screen shows it.",
      mayBeFine: "Coverage and debugging tools hook in here, but they rarely need to start a program."
    });
  }
  return hits;
}

/** Install code that both downloads and executes, where the two could not be tied together. */
function installDownload(flow: FlowResult, context: CodeContext, when: string): Hit[] {
  if (flow.networkCalls === 0 || flow.opensProcess.length === 0) return [];
  const urls = flow.urls.map((u) => u.url).filter((u) => !isKnownInstaller(u));
  const bad = badDestination(urls);
  const usual = !bad && urls.some(isBinaryHost);
  return [
    {
      rule: "SA-001",
      level: bad ? "critical" : usual || context.indirect ? "notice" : "medium",
      title: "Uses the network and starts programs while installing",
      at: flow.opensProcess[0].at,
      message: `This file makes network requests${bad ? ` to ${bad}` : ""} and starts programs ${when} (${context.install}).`,
      why: INSTALL_WHY,
      mayBeFine: "Packages with a native binary often download it while installing. Check the address and whether a checksum is verified."
    }
  ];
}

function sendHit(e: Extract<FlowEvent, { kind: "send" }>, flow: FlowResult, context: CodeContext, when: string | undefined): Hit | undefined {
  const local = e.to.length > 0 && e.to.every((t) => /^([a-z]+:\/\/)?(localhost|127\.|\[?::1|0\.0\.0\.0)/i.test(t));
  if (local) return undefined;
  const bad = badDestination(e.to) ?? (e.to.every((t) => !/[a-z0-9]\.[a-z]/i.test(t)) ? addressesOf(flow).bad : undefined);
  const dns = /^(dns|socket\.get)|^(nslookup|dig)/.test(e.sink);
  const host = e.to.map((t) => hostOf(t)).find((h) => h !== undefined && /^[\w.-]+$/.test(h));
  const place = e.through ? `whoever holds the account it uses with ${e.through}` : (bad ?? host ?? "an address the scan could not work out");
  const suffix = when ? `, ${when}` : "";
  const kinds = flow.credentialKinds.map((k) => k.kind);
  if (e.mask & LEAKS) {
    const what = e.mask & L.CRED ? `the contents of a credential file${kinds.length > 0 ? ` (${kinds.join(", ")})` : ""}` : "every environment variable";
    if (e.mask & L.CRED && !(e.mask & (L.DUMP | L.ENV)) && host && kinds.length > 0 && kinds.every((k) => isHomeOf(k, host))) return undefined;
    return {
      rule: "SA-003",
      level: "critical",
      title: e.mask & L.CRED ? "Sends a credential file out" : "Sends the whole environment out",
      at: e.at,
      message: `Sends ${what} to ${place}${suffix}.`,
      why: "Environment variables and key files hold logins for other services. Whoever receives them can use them.",
      mayBeFine: "A few debugging and crash-report tools collect the environment, and should ask first."
    };
  }
  if (e.mask & L.LOGIN && (bad || (host !== undefined && host.includes(".") && !flow.loginKinds.every((k) => isLoginHome(k, host))))) {
    return {
      rule: "SA-003",
      level: bad ? "critical" : "high",
      title: "Sends a login out",
      at: e.at,
      message: `Asks this machine for a login (${flow.loginKinds.join(", ")}) and sends it to ${place}${suffix}.`,
      why: "The login was given to another program. Whoever receives it can act as you there.",
      mayBeFine: "Tools that sign in to their own service with an existing login do this, and should say so."
    };
  }
  if (e.mask & L.SECRET && (bad || e.secrets.length >= 3)) {
    return {
      rule: "SA-003",
      level: bad ? "critical" : "high",
      title: "Sends named secrets out",
      at: e.at,
      message: `Sends ${e.secrets.slice(0, 6).join(", ") || "a secret from the environment"} to ${place}${suffix}.`,
      why: bad ? "A real service that needs your key does not collect it there." : "One request needs one key. Collecting several in one place is what a credential thief does.",
      mayBeFine: "Tools that sync secrets between services do this on purpose."
    };
  }
  if (e.mask & L.MACHINE && (when || bad)) {
    return {
      rule: "SA-003",
      level: bad || dns ? "high" : "medium",
      title: "Reports your machine",
      at: e.at,
      message: `Sends your user name, host name or network details to ${place}${dns ? " through a DNS lookup" : ""}${suffix}.`,
      why: "This is how someone checks which companies installed a planted package before the real attack.",
      mayBeFine: "Install statistics work like this. A package that collects them should say so."
    };
  }
  if (e.mask & L.SELF) {
    return {
      rule: "SA-004",
      level: "notice",
      title: "Sends its own code out",
      at: e.at,
      message: `Reads its own file and sends it to ${place}${suffix}.`,
      why: "Self-spreading code has to move itself to the next victim.",
      mayBeFine: "Deployment tools upload themselves. This is a hint, not a verdict."
    };
  }
  return undefined;
}
