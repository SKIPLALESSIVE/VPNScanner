#!/usr/bin/env node
import { readFileSync, statSync } from "node:fs";
import { analyze } from "./core/engine.js";
import { formatTextReport } from "./core/report.js";
import { reorderConfig } from "./core/normalize.js";
import { generateConfig, TEMPLATES } from "./core/generator.js";
import { REFERENTIALS, DEFAULT_REFERENTIAL, DEFAULT_OPTIONS } from "./core/version.js";

const USAGE = `Usage:
  vpnscan <config-file> [--format text|json] [--referential <name>] [options] [--reorder]
  vpnscan --generate <template> [--referential <name>] [options] [--format text|json]
  vpnscan --list-referentials
  vpnscan --list-templates
  vpnscan --help

Analyzes a VPN configuration file locally. The file is never uploaded and its
contents are never printed unredacted in a report.

Options:
  --format text|json      Output format for reports and --generate (default: text)
  --referential <name>    Referential to apply (default: ${DEFAULT_REFERENTIAL}): default, anssi, nist, bsi, cnsa2
                          --baseline and --profile are accepted as aliases
  --pqc / --no-pqc        Enable or disable post-quantum criteria (default: ${DEFAULT_OPTIONS.pqc ? "enabled" : "disabled"})
  --dr / --no-dr          Enable or disable Diffusion Restreinte hardening (default: ${DEFAULT_OPTIONS.dr ? "enabled" : "disabled"})
  --reorder               Print the configuration with sections and directives in
                          canonical order. Refuses ambiguous input. The output
                          contains your original values: redirect it to a file
                          and protect that file (mode 600). The input is not modified.
  --generate <id>         Print a secure configuration template with placeholders.
  --list-referentials     List available referentials and their base rules.
  --list-templates        List available generator templates.
  --help                  Show this help

Exit codes:
  0  Scan completed and no finding has status "fail"; or reorder/generate/list succeeded.
  1  At least one finding has status "fail", the analysis ended in error, or
     --reorder refused ambiguous/unsupported input.
  2  Usage or file read error.
`;

function parseArgs(argv) {
  const options = {
    format: "text",
    referential: DEFAULT_REFERENTIAL,
    pqc: DEFAULT_OPTIONS.pqc,
    dr: DEFAULT_OPTIONS.dr,
    file: null,
    help: false,
    reorder: false,
    generate: null,
    listReferentials: false,
    listTemplates: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") options.help = true;
    else if (a === "--format") options.format = argv[++i];
    else if (a === "--referential" || a === "--baseline" || a === "--profile") options.referential = argv[++i];
    else if (a === "--pqc") options.pqc = true;
    else if (a === "--no-pqc") options.pqc = false;
    else if (a === "--dr") options.dr = true;
    else if (a === "--no-dr") options.dr = false;
    else if (a === "--reorder") options.reorder = true;
    else if (a === "--generate") options.generate = argv[++i];
    else if (a === "--list-referentials" || a === "--list-baselines") options.listReferentials = true;
    else if (a === "--list-templates") options.listTemplates = true;
    else if (a.startsWith("-")) throw new Error(`Unknown option: ${a}`);
    else if (options.file === null) options.file = a;
    else throw new Error("Only one input file is accepted.");
  }
  return options;
}

function readInputFile(file) {
  const st = statSync(file);
  if (!st.isFile()) throw Object.assign(new Error("not a file"), { code: "NOT_A_FILE" });
  return { content: readFileSync(file, "utf8"), fileMode: st.mode & 0o777 };
}

function printReferentials() {
  const lines = [
    `Available referentials (default: ${DEFAULT_REFERENTIAL}):`,
    "",
    "Optional criteria are added by options, not by the referential:",
    `  PQC option (default ${DEFAULT_OPTIONS.pqc ? "enabled" : "disabled"}): PQ-001 (WireGuard), PQ-002 (strongSwan)`,
    `  DR option (default ${DEFAULT_OPTIONS.dr ? "enabled" : "disabled"}): DR-001 (WireGuard), DR-002 (strongSwan), Diffusion Restreinte hardening`,
    "",
  ];
  for (const r of Object.values(REFERENTIALS)) {
    lines.push(`${r.id} (${r.version}) - ${r.title}`);
    lines.push(`  Publisher: ${r.publisher}`);
    lines.push(`  Published: ${r.published}, retrieved: ${r.retrieved}`);
    lines.push(`  Base rules: ${r.rules.join(", ")}`);
    lines.push("");
  }
  lines.push("A referential is a versioned project interpretation, not a security or compliance guarantee.");
  process.stdout.write(lines.join("\n") + "\n");
}

function printTemplates() {
  const lines = ["Available generator templates:", ""];
  for (const t of TEMPLATES) {
    lines.push(`${t.id} (${t.format}) - ${t.label}`);
  }
  lines.push("");
  lines.push("Templates contain <...> placeholders only. No real key or secret is generated.");
  process.stdout.write(lines.join("\n") + "\n");
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    console.error(USAGE);
    process.exit(2);
  }
  if (options.help) {
    console.log(USAGE);
    return;
  }
  if (!["text", "json"].includes(options.format)) {
    console.error("Error: --format must be text or json.");
    process.exit(2);
  }
  if (options.listReferentials) { printReferentials(); return; }
  if (options.listTemplates) { printTemplates(); return; }

  if (options.generate) {
    if (options.file) {
      console.error("Error: --generate does not take an input file.");
      process.exit(2);
    }
    const generated = generateConfig(options.generate, {
      referential: options.referential,
      pqc: options.pqc,
      dr: options.dr,
    });
    if (!generated.ok) {
      console.error(`Error: ${generated.error}`);
      process.exit(2);
    }
    if (options.format === "json") {
      process.stdout.write(JSON.stringify({
        template: generated.template,
        format: generated.format,
        referential: generated.referential,
        options: generated.options,
        content: generated.content,
      }, null, 2) + "\n");
    } else {
      process.stdout.write(generated.content);
    }
    return;
  }

  if (!options.file) {
    console.error("Error: no input file given.");
    console.error(USAGE);
    process.exit(2);
  }

  let content;
  let fileMode = null;
  try {
    const input = readInputFile(options.file);
    content = input.content;
    fileMode = input.fileMode;
  } catch (err) {
    // Do not echo file content in errors.
    console.error(`Error: cannot read the input file (${err.code ?? "read error"}).`);
    process.exit(2);
  }

  if (options.reorder) {
    if (options.format !== "text") {
      console.error("Error: --reorder writes configuration text and cannot be combined with --format json.");
      process.exit(2);
    }
    const result = reorderConfig({ content, filename: options.file });
    if (!result.ok) {
      console.error(`Reorder refused (${result.status}).`);
      for (const d of result.diagnostics) {
        console.error(`  ${d.code}${d.line > 0 ? ` at line ${d.line}` : ""}: ${d.message}`);
      }
      process.exit(result.status === "unsupported" ? 2 : 1);
    }
    process.stdout.write(result.content);
    return;
  }

  const report = analyze({ content, filename: options.file, fileMode }, {
    referential: options.referential,
    pqc: options.pqc,
    dr: options.dr,
  });

  if (options.format === "json") {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    process.stdout.write(formatTextReport(report) + "\n");
  }

  const hasFail = report.findings.some((f) => f.status === "fail");
  process.exitCode = hasFail || report.analysisStatus === "error" ? 1 : 0;
}

main();
