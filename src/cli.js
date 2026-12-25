#!/usr/bin/env node
import { readFileSync, statSync } from "node:fs";
import { analyze } from "./core/engine.js";
import { formatTextReport } from "./core/report.js";

const USAGE = `Usage: vpnscan <config-file> [--format text|json] [--profile <name>] [--help]

Analyzes a VPN configuration file locally. The file is never uploaded and its
contents are never printed unredacted.

Options:
  --format text|json   Output format (default: text)
  --profile <name>     Baseline profile (default: default)
  --help               Show this help

Exit codes:
  0  Scan completed and no finding has status "fail".
  1  At least one finding has status "fail", or the analysis ended in error.
  2  Usage or file read error.
`;

function parseArgs(argv) {
  const options = { format: "text", profile: "default", file: null, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") options.help = true;
    else if (a === "--format") options.format = argv[++i];
    else if (a === "--profile") options.profile = argv[++i];
    else if (a.startsWith("-")) throw new Error(`Unknown option: ${a}`);
    else if (options.file === null) options.file = a;
    else throw new Error("Only one input file is accepted.");
  }
  return options;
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
  if (!options.file) {
    console.error("Error: no input file given.");
    console.error(USAGE);
    process.exit(2);
  }
  if (!["text", "json"].includes(options.format)) {
    console.error("Error: --format must be text or json.");
    process.exit(2);
  }

  let content;
  let fileMode = null;
  try {
    const st = statSync(options.file);
    if (!st.isFile()) {
      console.error("Error: the input path is not a regular file.");
      process.exit(2);
    }
    fileMode = st.mode & 0o777;
    content = readFileSync(options.file, "utf8");
  } catch (err) {
    // Do not echo file content in errors.
    console.error(`Error: cannot read the input file (${err.code ?? "read error"}).`);
    process.exit(2);
  }

  const report = analyze({ content, filename: options.file, fileMode }, { profile: options.profile });

  if (options.format === "json") {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    process.stdout.write(formatTextReport(report) + "\n");
  }

  const hasFail = report.findings.some((f) => f.status === "fail");
  process.exitCode = hasFail || report.analysisStatus === "error" ? 1 : 0;
}

main();
