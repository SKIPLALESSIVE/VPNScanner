#!/usr/bin/env node
import { readFileSync, statSync } from "node:fs";
import { analyze } from "./core/engine.js";
import { formatTextReport } from "./core/report.js";
import { reorderConfig } from "./core/normalize.js";
import { generateConfig, TEMPLATES } from "./core/generator.js";
import { BASELINES, DEFAULT_BASELINE } from "./core/version.js";

const USAGE = `Usage:
  vpnscan <config-file> [--format text|json] [--baseline <name>] [--reorder]
  vpnscan --generate <template> [--baseline <name>] [--format text|json]
  vpnscan --list-baselines
  vpnscan --list-templates
  vpnscan --help

Analyzes a VPN configuration file locally. The file is never uploaded and its
contents are never printed unredacted in a report.

Options:
  --format text|json   Output format for reports and --generate (default: text)
  --baseline <name>    Baseline / referential to apply (default: ${DEFAULT_BASELINE})
                       --profile is accepted as an alias of --baseline
  --reorder            Print the configuration with sections and directives in
                       canonical order. Refuses ambiguous input. The output
                       contains your original values: redirect it to a file
                       and protect that file (mode 600). The input is not modified.
  --generate <id>      Print a secure configuration template with placeholders.
  --list-baselines     List available baselines and their rules.
  --list-templates     List available generator templates.
  --help               Show this help

Exit codes:
  0  Scan completed and no finding has status "fail"; or reorder/generate/list succeeded.
  1  At least one finding has status "fail", the analysis ended in error, or
     --reorder refused ambiguous/unsupported input.
  2  Usage or file read error.
`;

function parseArgs(argv) {
  const options = {
    format: "text", baseline: null, file: null, help: false,
    reorder: false, generate: null, listBaselines: false, listTemplates: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") options.help = true;
    else if (a === "--format") options.format = argv[++i];
    else if (a === "--baseline" || a === "--profile") options.baseline = argv[++i];
    else if (a === "--reorder") options.reorder = true;
    else if (a === "--generate") options.generate = argv[++i];
    else if (a === "--list-baselines") options.listBaselines = true;
    else if (a === "--list-templates") options.listTemplates = true;
    else if (a.startsWith("-")) throw new Error(`Unknown option: ${a}`);
    else if (options.file === null) options.file = a;
    else throw new Error("Only one input file is accepted.");
  }
  if (!options.baseline) options.baseline = DEFAULT_BASELINE;
  return options;
}

function readInputFile(file) {
  const st = statSync(file);
  if (!st.isFile()) throw Object.assign(new Error("not a file"), { code: "NOT_A_FILE" });
  return { content: readFileSync(file, "utf8"), fileMode: st.mode & 0o777 };
}

function printBaselines() {
  const lines = ["Available baselines (default: " + DEFAULT_BASELINE + "):", ""];
  for (const b of Object.values(BASELINES)) {
    lines.push(`${b.id} (${b.version}) - ${b.title}`);
    lines.push(`  Publisher: ${b.publisher}`);
    lines.push(`  Published: ${b.published}, retrieved: ${b.retrieved}`);
    lines.push(`  Rules: ${b.rules.join(", ")}`);
    lines.push("");
  }
  lines.push("A baseline is a versioned project interpretation, not a security or compliance guarantee.");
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
  if (options.listBaselines) { printBaselines(); return; }
  if (options.listTemplates) { printTemplates(); return; }

  if (options.generate) {
    if (options.file) {
      console.error("Error: --generate does not take an input file.");
      process.exit(2);
    }
    const generated = generateConfig(options.generate, { baseline: options.baseline });
    if (!generated.ok) {
      console.error(`Error: ${generated.error}`);
      process.exit(2);
    }
    if (options.format === "json") {
      process.stdout.write(JSON.stringify({
        template: generated.template,
        format: generated.format,
        baseline: generated.baseline,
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

  const report = analyze({ content, filename: options.file, fileMode }, { baseline: options.baseline });

  if (options.format === "json") {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    process.stdout.write(formatTextReport(report) + "\n");
  }

  const hasFail = report.findings.some((f) => f.status === "fail");
  process.exitCode = hasFail || report.analysisStatus === "error" ? 1 : 0;
}

main();
