// The whole site as one small program for a server with Docker. Nothing to install: it runs in the plain node image.
// SITE holds the plan that scripts/make-server-file.mjs packs: what to take from the two public repositories, at fixed
// commits, and what to add. Nothing is served unless all files together match SITE_SHA256, so a changed download is refused.
const http = require("http"), zlib = require("zlib"), crypto = require("crypto"), fs = require("fs");
const want = process.env.SITE_SHA256, kept = (process.env.KEEP || "/home/node") + "/site-" + want + ".json", sha = s => crypto.createHash("sha256").update(s).digest("hex");
const TYPES = { html: "text/html", js: "text/javascript", mjs: "text/javascript", json: "application/json", css: "text/css", svg: "image/svg+xml", md: "text/markdown" };
async function build() {
  const { from, files } = JSON.parse(zlib.brotliDecompressSync(Buffer.from(process.env.SITE, "base64"))), got = {}, out = {};
  const get = at => got[at] ||= fetch(from[at[0]] + at.slice(1), { signal: AbortSignal.timeout(60000) }).then(r => { if (!r.ok) throw Error(at + " answered " + r.status); return r.text(); });
  await Promise.all(Object.keys(files).map(async name => {
    const f = files[name];
    if (typeof f === "string") return out[name] = await get(f);
    const lines = f[0] ? (await get(f[0])).split("\n") : [];
    out[name] = f.slice(1).flatMap(p => typeof p === "string" ? [p] : lines.slice(p[0], p[0] + p[1])).join("\n");
  }));
  const text = JSON.stringify(Object.keys(files).map(n => [n, out[n]]));
  if (sha(text) !== want) throw Error("the files are not the ones that were packed");
  return text;
}
async function site() {
  try { const t = fs.readFileSync(kept, "utf8"); if (sha(t) === want) return t; } catch (e) {}
  for (;;) try { const t = await build(); try { fs.writeFileSync(kept, t); } catch (e) { console.error("Could not keep a copy", e.code); } return t; }
  catch (e) { console.error("Not ready yet:", e.message); await new Promise(r => setTimeout(r, 15000)); }
}
site().then(text => {
  const ready = new Map(JSON.parse(text).map(([name, body]) => {
    const raw = Buffer.from(body), tag = '"' + sha(raw).slice(0, 20) + '"', head = { "content-type": (TYPES[name.split(".").pop()] || "text/plain") + "; charset=utf-8", "cache-control": "no-cache", etag: tag, vary: "accept-encoding", "x-content-type-options": "nosniff", "access-control-allow-origin": "*" };
    if (name === "runtime/sandbox-worker.js") head["content-security-policy"] = "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";
    return ["/" + name, { raw, gz: zlib.gzipSync(raw, { level: 9 }), head, tag }];
  }));
  http.createServer((q, r) => {
    let path = ""; try { path = decodeURIComponent(q.url.split("?")[0]); } catch (e) {}
    const say = (code, t, h) => { r.writeHead(code, { "content-type": "text/plain", "access-control-allow-origin": "*", ...h }); r.end(t); };
    if (path === "/health") return say(200, "ok");
    if (q.method !== "GET" && q.method !== "HEAD") return say(405, "", { allow: "GET, HEAD" });
    const file = ready.get(path === "/" ? "/index.html" : path);
    if (!file) return say(404, "Not found");
    if (q.headers["if-none-match"] === file.tag) { r.writeHead(304, file.head); return r.end(); }
    const gz = /\bgzip\b/.test(q.headers["accept-encoding"] || ""), body = gz ? file.gz : file.raw;
    r.writeHead(200, { ...file.head, "content-length": body.length, ...(gz ? { "content-encoding": "gzip" } : {}) });
    r.end(q.method === "HEAD" ? undefined : body);
  }).listen(Number(process.env.PORT || 3000), () => console.log("The site is up, " + ready.size + " files"));
});
for (const s of ["SIGTERM", "SIGINT"]) process.on(s, () => process.exit(0));
