import { FORMATS } from "./version.js";
import { redactFreeText } from "./redact.js";

const MAX_BYTES = 64 * 1024;
const MAX_LINES = 2000;
const MAX_DEPTH = 32;
const MAX_NODES = 10000;
const MAX_PHASE1 = 64;
const MAX_PHASE2 = 64;

const PHASE1_CHILDREN = new Set([
  "ikeid", "iketype", "protocol", "interface", "remote-gw", "authentication_method",
  "pre-shared-key", "certificate", "encryption-algorithm", "hash-algorithm",
  "dhgroup", "lifetime", "reauth_time", "rekey_time", "rand_time", "mobike",
  "dpd_delay", "dpd_maxfail", "nat_traversal", "disabled", "description",
  "localid", "remoteid", "myid_type", "myid_data", "peerid_type", "peerid_data",
  "certref", "caref", "cert", "ca", "mode", "splitconn", "pools", "responderonly",
  "reauth", "passive", "tfc", "dns", "childless", "mobile",
]);
const PHASE2_CHILDREN = new Set([
  "ikeid", "mode", "reqid", "localid", "remoteid", "disabled", "description",
  "encryption-algorithm-option", "hash-algorithm-option", "pfsgroup", "lifetime",
  "life_bytes", "life_time", "life_packets", "natlocalid", "natremoteid", "networks",
  "protocol", "ais", "keepalive", "rekey", "rand_time", "mobile", "tunnel", "vti",
  "transport", "pinghost",
]);

function diag(diagnostics, code, status, severity, message, line) {
  diagnostics.push({ code, status, severity, message, line });
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === "\n") line++;
  }
  return line;
}

function xmlDecode(value) {
  return value
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&amp;/g, "&");
}

// Minimal well-formed XML tree parser. It never expands entities, rejects
// DOCTYPE/ENTITY declarations and fails closed on malformed input.
function parseXmlTree(text, diagnostics) {
  const root = { name: "#root", line: 1, children: [], text: "" };
  const stack = [root];
  let nodes = 0;
  let i = 0;
  let sawRoot = false;
  const pushNode = (node) => {
    nodes++;
    if (nodes > MAX_NODES) {
      diag(diagnostics, "TOO_MANY_NODES", "error", "high", `The XML tree exceeds ${MAX_NODES} nodes.`, node.line);
      return false;
    }
    if (stack.length > MAX_DEPTH) {
      diag(diagnostics, "TOO_DEEP", "error", "high", `XML nesting exceeds the depth limit of ${MAX_DEPTH}.`, node.line);
      return false;
    }
    stack[stack.length - 1].children.push(node);
    return true;
  };
  while (i < text.length) {
    if (text[i] !== "<") {
      let next = text.indexOf("<", i);
      if (next === -1) next = text.length;
      const chunk = text.slice(i, next);
      if (stack.length === 1 && chunk.trim() !== "") {
        diag(diagnostics, "MALFORMED_XML", "error", "high", "Text appears outside the XML root element.", lineNumberAt(text, i));
        return null;
      }
      stack[stack.length - 1].text += xmlDecode(chunk);
      i = next;
      continue;
    }
    if (text.startsWith("<!--", i)) {
      const end = text.indexOf("-->", i + 4);
      if (end === -1) {
        diag(diagnostics, "MALFORMED_XML", "error", "high", "An XML comment is not closed.", lineNumberAt(text, i));
        return null;
      }
      i = end + 3;
      continue;
    }
    if (text.startsWith("<![CDATA[", i)) {
      const end = text.indexOf("]]>", i + 9);
      if (end === -1) {
        diag(diagnostics, "MALFORMED_XML", "error", "high", "A CDATA section is not closed.", lineNumberAt(text, i));
        return null;
      }
      stack[stack.length - 1].text += text.slice(i + 9, end);
      i = end + 3;
      continue;
    }
    if (text.startsWith("<?", i)) {
      const end = text.indexOf("?>", i + 2);
      if (end === -1) {
        diag(diagnostics, "MALFORMED_XML", "error", "high", "An XML processing instruction is not closed.", lineNumberAt(text, i));
        return null;
      }
      i = end + 2;
      continue;
    }
    if (text.startsWith("<!", i)) {
      diag(diagnostics, "UNSUPPORTED_XML_DECLARATION", "error", "high",
        "DOCTYPE and other XML declarations are not accepted.", lineNumberAt(text, i));
      return null;
    }
    const end = text.indexOf(">", i);
    if (end === -1) {
      diag(diagnostics, "MALFORMED_XML", "error", "high", "An XML tag is not closed.", lineNumberAt(text, i));
      return null;
    }
    const line = lineNumberAt(text, i);
    const tag = text.slice(i + 1, end).trim();
    i = end + 1;
    if (tag.startsWith("/")) {
      const name = tag.slice(1).trim();
      if (!/^[A-Za-z_][A-Za-z0-9_.:-]*$/.test(name)) {
        diag(diagnostics, "MALFORMED_XML", "error", "high", "Invalid closing tag.", line);
        return null;
      }
      if (stack.length <= 1) {
        diag(diagnostics, "MALFORMED_XML", "error", "high", `Closing tag </${name}> has no matching opening tag.`, line);
        return null;
      }
      const open = stack.pop();
      if (open.name !== name) {
        diag(diagnostics, "MALFORMED_XML", "error", "high",
          `Closing tag </${name}> does not match <${open.name}>.`, line);
        return null;
      }
      continue;
    }
    const selfClosing = tag.endsWith("/");
    const body = selfClosing ? tag.slice(0, -1).trim() : tag;
    const nameMatch = /^([A-Za-z_][A-Za-z0-9_.:-]*)(\s[^<>]*)?$/.exec(body);
    if (!nameMatch) {
      diag(diagnostics, "MALFORMED_XML", "error", "high", "Invalid XML tag.", line);
      return null;
    }
    const name = nameMatch[1];
    if (stack.length === 1) {
      if (sawRoot) {
        diag(diagnostics, "MALFORMED_XML", "error", "high", "More than one XML root element was found.", line);
        return null;
      }
      sawRoot = true;
    }
    const node = { name, line, children: [], text: "" };
    if (!pushNode(node)) return null;
    if (!selfClosing) stack.push(node);
  }
  if (stack.length !== 1) {
    const open = stack[stack.length - 1];
    diag(diagnostics, "MALFORMED_XML", "error", "high", `Element <${open.name}> is not closed.`, open.line);
    return null;
  }
  if (!sawRoot || root.children.length !== 1) {
    diag(diagnostics, "MALFORMED_XML", "error", "high", "The XML input has no single root element.", 1);
    return null;
  }
  return root.children[0];
}

function childElements(node, name) {
  return node.children.filter((c) => c.name === name);
}

function firstChild(node, name) {
  return node.children.find((c) => c.name === name) ?? null;
}

function textOf(node) {
  return node ? node.text.trim() : "";
}

function collectText(node, name) {
  const found = childElements(node, name);
  if (found.length === 0) return null;
  return { value: textOf(found[0]).toLowerCase(), line: node.line, duplicates: found.length > 1 ? found.slice(1) : [] };
}

function collectAlgorithms(node, tagName) {
  const out = [];
  for (const c of childElements(node, tagName)) {
    const name = firstChild(c, "name");
    const keylen = firstChild(c, "keylen");
    const label = name ? `${textOf(name)}${keylen ? "-" + textOf(keylen) : ""}` : textOf(c);
    out.push({ value: label.toLowerCase(), line: c.line });
  }
  return out;
}

function collectList(node, tagName) {
  return childElements(node, tagName).map((c) => ({ value: textOf(c).toLowerCase(), line: c.line }));
}

export function parsePfSense(text) {
  const format = FORMATS.pfsense;
  const diagnostics = [];
  const unsupported = [];
  const result = {
    format: format.id,
    parserVersion: format.parserVersion,
    status: "ok",
    diagnostics,
    unsupported,
    phase1: [],
    phase2: [],
    lineCount: 0,
  };
  const fail = (code, status, severity, message) => {
    diag(diagnostics, code, status, severity, message, 0);
    result.status = "error";
    return result;
  };

  if (typeof text !== "string" || text.length === 0) {
    return fail("EMPTY_INPUT", "error", "high", "The input is empty.");
  }
  if (new TextEncoder().encode(text).length > MAX_BYTES) {
    return fail("TOO_LARGE", "error", "high", `The input exceeds the ${MAX_BYTES} byte limit.`);
  }
  if (text.includes("\uFFFD")) {
    return fail("ENCODING_INVALID", "error", "high", "The input contains invalid UTF-8 sequences.");
  }
  const clean = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const lines = clean.split("\n");
  if (lines.length > MAX_LINES) {
    return fail("TOO_MANY_LINES", "error", "high", `The input exceeds the ${MAX_LINES} line limit.`);
  }
  result.lineCount = lines.length;

  const root = parseXmlTree(clean, diagnostics);
  if (!root) {
    result.status = "error";
    return result;
  }
  if (root.name !== "pfsense" && root.name !== "opnsense") {
    return fail("UNSUPPORTED_ROOT", "error", "high",
      `Root element <${redactFreeText(root.name)}> is not <pfsense> or <opnsense>.`);
  }

  const ipsecBlocks = childElements(root, "ipsec");
  if (ipsecBlocks.length === 0) {
    return fail("NO_IPSEC_SECTION", "error", "high", "No <ipsec> section was found.");
  }
  if (ipsecBlocks.length > 1) {
    diag(diagnostics, "DUPLICATE_SECTION", "inconclusive", "high", "More than one <ipsec> section was found.", ipsecBlocks[1].line);
  }

  const checkChildSet = (node, allowed, context) => {
    for (const c of node.children) {
      if (!allowed.has(c.name)) {
        unsupported.push({ line: c.line, context, key: c.name });
        diag(diagnostics, "UNKNOWN_KEY", "unsupported", "low",
          `Unsupported setting <${redactFreeText(c.name)}> in ${context}. It was not evaluated.`, c.line);
      }
    }
  };

  const ipsec = ipsecBlocks[0];
  const p1Nodes = childElements(ipsec, "phase1");
  const p2Nodes = childElements(ipsec, "phase2");
  if (p1Nodes.length === 0 && p2Nodes.length === 0) {
    return fail("NO_IPSEC_SECTION", "error", "high", "The <ipsec> section has no phase1 or phase2 entry.");
  }

  for (const p1 of p1Nodes) {
    if (result.phase1.length >= MAX_PHASE1) {
      return fail("TOO_MANY_ENTRIES", "error", "high", "Too many phase1 entries.");
    }
    checkChildSet(p1, PHASE1_CHILDREN, "ipsec.phase1");
    const ikeid = textOf(firstChild(p1, "ikeid"));
    const seen = new Set();
    for (const child of p1.children) {
      if (["ikeid", "iketype", "authentication_method", "pre-shared-key", "hash-algorithm", "dhgroup", "encryption-algorithm"].includes(child.name)) {
        if (seen.has(child.name)) {
          diag(diagnostics, "DUPLICATE_KEY", "inconclusive", "high",
            `Element <${child.name}> appears more than once in a phase1 entry.`, child.line);
        }
        seen.add(child.name);
      }
    }
    const pskNode = firstChild(p1, "pre-shared-key");
    result.phase1.push({
      name: ikeid || "(no ikeid)",
      line: p1.line,
      ikeType: collectText(p1, "iketype"),
      authMethod: collectText(p1, "authentication_method"),
      psk: pskNode ? { line: pskNode.line } : null,
      encAlgs: collectAlgorithms(p1, "encryption-algorithm"),
      hashAlgs: collectList(p1, "hash-algorithm"),
      dhgroups: collectList(p1, "dhgroup"),
    });
  }

  for (const p2 of p2Nodes) {
    if (result.phase2.length >= MAX_PHASE2) {
      return fail("TOO_MANY_ENTRIES", "error", "high", "Too many phase2 entries.");
    }
    checkChildSet(p2, PHASE2_CHILDREN, "ipsec.phase2");
    const ikeid = textOf(firstChild(p2, "ikeid"));
    const seen = new Set();
    for (const child of p2.children) {
      if (["ikeid", "pfsgroup", "lifetime"].includes(child.name)) {
        if (seen.has(child.name)) {
          diag(diagnostics, "DUPLICATE_KEY", "inconclusive", "high",
            `Element <${child.name}> appears more than once in a phase2 entry.`, child.line);
        }
        seen.add(child.name);
      }
    }
    result.phase2.push({
      name: ikeid || "(no ikeid)",
      line: p2.line,
      encAlgs: collectAlgorithms(p2, "encryption-algorithm-option"),
      hashAlgs: collectList(p2, "hash-algorithm-option"),
      pfsgroup: collectText(p2, "pfsgroup"),
    });
  }

  for (const group of [result.phase1, result.phase2]) {
    const names = new Set();
    for (const item of group) {
      if (item.name !== "(no ikeid)") {
        if (names.has(item.name)) {
          diag(diagnostics, "DUPLICATE_NAME", "inconclusive", "high",
            `IPsec entry \"${redactFreeText(item.name)}\" appears more than once in the same section.`, item.line);
        }
        names.add(item.name);
      }
    }
  }

  if (diagnostics.some((d) => d.status === "error")) result.status = "error";
  else if (diagnostics.some((d) => d.status === "inconclusive")) result.status = "inconclusive";
  return result;
}

export const __parser = { parseXmlTree };
