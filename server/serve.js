// The whole site as one small program for a server with Docker. Nothing to install: it runs in the plain node image.
// The packed site comes in as SITE_0, SITE_1, … because one setting can hold only 128 KB. scripts/make-server-file.mjs packs it.
const http = require("http"), zlib = require("zlib"), crypto = require("crypto");
let packed = "";
for (let i = 0; process.env["SITE_" + i]; i++) packed += process.env["SITE_" + i];
const bytes = Buffer.from(packed, "base64");
if (crypto.createHash("sha256").update(bytes).digest("hex") !== process.env.SITE_SHA256) { console.error("The packed site is damaged"); process.exit(1); }
const files = new Map(Object.entries(JSON.parse(zlib.brotliDecompressSync(bytes).toString())));
const TYPES = { html: "text/html", js: "text/javascript", mjs: "text/javascript", json: "application/json", css: "text/css", svg: "image/svg+xml", txt: "text/plain", md: "text/markdown", hocon: "text/plain" };
const ready = new Map();
for (const [name, text] of files) {
  const raw = Buffer.from(text), type = TYPES[name.split(".").pop()] || "text/plain", tag = '"' + crypto.createHash("sha256").update(raw).digest("hex").slice(0, 20) + '"';
  const head = { "content-type": type + "; charset=utf-8", "cache-control": "no-cache", etag: tag, vary: "accept-encoding", "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin", "access-control-allow-origin": "*" };
  if (name === "runtime/sandbox-worker.js") head["content-security-policy"] = "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";
  ready.set("/" + name, { raw, gz: zlib.gzipSync(raw, { level: 9 }), head, tag });
}
http.createServer((q, r) => {
  let path; try { path = decodeURIComponent(q.url.split("?")[0]); } catch (e) { path = ""; }
  if (path === "/health") { r.writeHead(200, { "content-type": "text/plain" }); return r.end("ok"); }
  if (q.method !== "GET" && q.method !== "HEAD") { r.writeHead(405, { allow: "GET, HEAD" }); return r.end(); }
  const file = ready.get(path === "/" ? "/index.html" : path);
  if (!file) { r.writeHead(404, { "content-type": "text/plain; charset=utf-8", "access-control-allow-origin": "*" }); return r.end("Not found"); }
  if (q.headers["if-none-match"] === file.tag) { r.writeHead(304, file.head); return r.end(); }
  const gz = /\bgzip\b/.test(q.headers["accept-encoding"] || ""), body = gz ? file.gz : file.raw;
  r.writeHead(200, { ...file.head, "content-length": body.length, ...(gz ? { "content-encoding": "gzip" } : {}) });
  r.end(q.method === "HEAD" ? undefined : body);
}).listen(Number(process.env.PORT || 3000), () => console.log("The site is up, " + ready.size + " files"));
for (const s of ["SIGTERM", "SIGINT"]) process.on(s, () => process.exit(0));
