#!/usr/bin/env node
// Supply-chain guard. Looks for two ways a repository gets poisoned:
//   - package.json install scripts that download or hide code
//   - font files that are not fonts, or that carry script code
//
//   node scripts/supply-chain-guard.mjs [--root <dir>] [--baseline <dir>]... [--json]
//
// Exits 0 when clean and non-zero on a finding or an error. A baseline is an
// earlier copy of the repository: findings whose install command or font file
// has not changed since then are only counted.

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const IGNORED_FOLDERS = new Set(
  ".git node_modules .next dist build .worktrees __pycache__ coverage .expo .claude".split(" "),
);
const INSTALL_SCRIPTS = "preinstall install postinstall prepare preuninstall postuninstall".split(" ");

// [code, severity, pattern, explanation]
const COMMAND_RULES = [
  ["lifecycle-pipe-to-shell", "critical",
    /\b(?:curl|wget)\b[^|]*\|\s*(?:(?:\/usr)?\/bin\/)?(?:env\s+)?(?:(?:ba|z|da|a|k)?sh|node|python3?|perl|ruby)\b/i,
    "sends a download straight into a shell or interpreter"],
  ["lifecycle-powershell-exec", "critical",
    /\b(?:powershell(?:\.exe)?|pwsh|invoke-webrequest|invoke-expression|iex)\b|(?:^|\s)-enc(?:odedcommand)?\b/i,
    "runs PowerShell or an encoded command"],
  ["lifecycle-eval-exec", "high",
    /\b(?:eval\s*\(|new\s+Function\s*\(|child_process\b)/i,
    "builds and runs code on the fly"],
  ["lifecycle-obfuscated-payload", "high",
    /base64\s+(?:-d|--decode)|Buffer\.from\s*\([^)]*['"]base64['"]|\batob\s*\(|String\.fromCharCode|(?:\\x[0-9a-f]{2}){4,}/i,
    "hides its content with base64, character codes or hex"],
  ["lifecycle-remote-fetch", "high",
    /\b(?:curl|wget|fetch|http\.get|https\.get)\b[^\n]*https?:\/\//i,
    "downloads from the network during install"],
];

const FONT_CONTENT_RULES = [
  ["font-embedded-script-tag", /<script\b/i, "contains a <script> tag"],
  ["font-embedded-svg-handler", /<svg\b[^>]*\bon[a-z]+\s*=/i, "contains an SVG event handler"],
  ["font-embedded-js-uri", /javascript:/i, "contains a javascript: link"],
  ["font-embedded-eval", /\b(?:eval|Function)\s*\(/, "contains an eval() or Function() call"],
  ["font-embedded-php-or-shebang", /<\?php|^#!\/(?:usr\/)?bin\//im, "contains a script header"],
];

// The first four bytes a real font of each type may start with.
const SFNT = "\x00\x01\x00\x00";
const FONT_SIGNATURES = {
  ".woff2": ["wOF2"],
  ".woff": ["wOFF"],
  ".otf": ["OTTO", SFNT, "ttcf"],
  ".ttf": [SFNT, "true", "ttcf"],
};

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

/** Findings for the text of one package.json. */
export function auditPackageJsonText(text, file = "package.json") {
  const broken = (reason) => [{ code: "invalid-package-json", severity: "high", file, reason, evidence: sha256(text) }];
  let manifest;
  try {
    manifest = JSON.parse(text);
  } catch {
    return broken("is not valid JSON");
  }
  if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
    return broken("is not a JSON object");
  }
  const scripts = new Map(Object.entries(manifest.scripts ?? {}));
  return INSTALL_SCRIPTS.filter((hook) => typeof scripts.get(hook) === "string").flatMap((hook) => {
    const command = scripts.get(hook);
    return COMMAND_RULES.filter(([, , pattern]) => pattern.test(command)).map(([code, severity, , reason]) => ({
      code, severity, file, hook, reason: `"${hook}" script ${reason}`, evidence: sha256(command),
    }));
  });
}

/** Findings for the bytes of one font file. */
export function inspectFontBuffer(bytes, file) {
  const signatures = FONT_SIGNATURES[extname(file).toLowerCase()];
  if (!signatures) {
    return [];
  }
  const content = Buffer.from(bytes).toString("latin1");
  const problems = FONT_CONTENT_RULES.filter(([, pattern]) => pattern.test(content)).map(([code, , reason]) => [code, reason]);
  if (!signatures.includes(content.slice(0, 4))) {
    problems.unshift(["fake-font-magic", "does not start like a font of its type"]);
  }
  const evidence = sha256(bytes);
  return problems.map(([code, reason]) => ({ code, severity: "critical", file, reason, evidence }));
}

/** Check every package.json and font file below `root`. */
export function scanRepository(root) {
  const report = { ok: true, scannedPackageFiles: 0, scannedFontFiles: 0, findings: [] };
  const visit = (folder) => {
    for (const entry of readdirSync(join(root, folder), { withFileTypes: true })) {
      const file = folder ? `${folder}/${entry.name}` : entry.name;
      if (entry.isDirectory() && !IGNORED_FOLDERS.has(entry.name)) {
        visit(file);
      } else if (entry.isFile() && entry.name === "package.json") {
        report.scannedPackageFiles += 1;
        report.findings.push(...auditPackageJsonText(readFileSync(join(root, file), "utf8"), file));
      } else if (entry.isFile() && extname(entry.name).toLowerCase() in FONT_SIGNATURES) {
        report.scannedFontFiles += 1;
        report.findings.push(...inspectFontBuffer(readFileSync(join(root, file)), file));
      }
    }
  };
  visit("");
  report.ok = report.findings.length === 0;
  return report;
}

function main() {
  const { values } = parseArgs({
    options: {
      root: { type: "string", default: "." },
      baseline: { type: "string", multiple: true, default: [] },
      json: { type: "boolean", default: false },
    },
  });
  for (const dir of [values.root, ...values.baseline]) {
    if (!statSync(dir, { throwIfNoEntry: false })?.isDirectory()) {
      throw new Error(`not a directory: ${dir}`);
    }
  }

  const identity = (f) => JSON.stringify([f.code, f.file, f.hook, f.evidence]);
  const known = new Set(values.baseline.flatMap((dir) => scanRepository(dir).findings.map(identity)));
  const report = scanRepository(values.root);
  const total = report.findings.length;
  report.findings = report.findings.filter((f) => !known.has(identity(f)));
  report.olderFindingCount = total - report.findings.length;
  report.ok = report.findings.length === 0;
  process.exitCode = report.ok ? 0 : 1;

  if (values.json) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  if (report.ok) {
    console.log(`PASS: supply-chain-guard checked ${report.scannedPackageFiles} package.json and ${report.scannedFontFiles} font file(s).`);
  } else {
    console.error(`FAIL: supply-chain-guard detected ${report.findings.length} finding(s):`);
    for (const f of report.findings) {
      console.error(`  [${f.severity.toUpperCase()}] ${f.code} ${f.file} - ${f.reason}`);
    }
  }
  if (report.olderFindingCount > 0) {
    console.log(`  ${report.olderFindingCount} older finding(s) in unchanged content (not blocking).`);
  }
}

// Compare real paths: through a symlinked folder a plain comparison would skip the scan and still exit 0.
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  try {
    main();
  } catch (err) {
    console.error(`ERROR: supply-chain-guard could not run: ${err.message}`);
    process.exitCode = 2;
  }
}
