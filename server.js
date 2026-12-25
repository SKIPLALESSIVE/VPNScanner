// Local static file server for the web interface.
// It serves files only. It does not accept uploads and does not log requests
// or configuration content. Binds to 127.0.0.1 by default.
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize, resolve, sep } from "node:path";

const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? "127.0.0.1";
const ROOT = resolve(process.cwd());
const MOUNTS = [
  { prefix: "/src/core/", dir: resolve(ROOT, "src/core") },
  { prefix: "/docs/", dir: resolve(ROOT, "docs") },
  { prefix: "/", dir: resolve(ROOT, "web") },
];
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".md": "text/plain; charset=utf-8",
};

function resolvePath(urlPath) {
  for (const m of MOUNTS) {
    if (!urlPath.startsWith(m.prefix)) continue;
    const rel = urlPath.slice(m.prefix.length) || "index.html";
    const full = resolve(m.dir, normalize(rel));
    if (full !== m.dir && !full.startsWith(m.dir + sep)) return null;
    return full;
  }
  return null;
}

createServer(async (req, res) => {
  try {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain" }).end("Method Not Allowed");
      return;
    }
    const url = new URL(req.url, "http://localhost");
    const file = resolvePath(decodeURIComponent(url.pathname));
    if (!file) {
      res.writeHead(403, { "Content-Type": "text/plain" }).end("Forbidden");
      return;
    }
    const data = await readFile(file);
    res.writeHead(200, {
      "Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    });
    res.end(req.method === "HEAD" ? undefined : data);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain" }).end("Not Found");
  }
}).listen(PORT, HOST, () => {
  console.log(`VPN Configuration Scanner web interface: http://${HOST}:${PORT}/`);
  console.log("Files are analyzed in the browser. Nothing is uploaded.");
});
