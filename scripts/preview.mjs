// Serves the static build (dist/client/) on http://localhost:4321, because
// `astro preview` does not support the Vercel adapter. Pages only: the
// endpoints in src/pages/api/ need `npm run dev`.
//
// Usage: npm run build && npm run preview
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";

const root = "dist/client";
const port = Number(process.env.PORT ?? 4321);
const types = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css",
  ".js": "text/javascript",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".xml": "application/xml",
  ".txt": "text/plain",
  ".webmanifest": "application/manifest+json",
  ".woff2": "font/woff2",
};

createServer(async (req, res) => {
  const pathname = decodeURIComponent(new URL(req.url ?? "/", "http://localhost").pathname);
  // Same as Vercel with trailingSlash: 'always': /page -> /page/
  if (!pathname.endsWith("/") && !extname(pathname)) {
    res.writeHead(308, { Location: `${pathname}/` }).end();
    return;
  }
  const file = join(root, normalize(pathname.endsWith("/") ? `${pathname}index.html` : pathname));
  try {
    const body = await readFile(file.startsWith(root) ? file : join(root, "404.html"));
    res.writeHead(200, { "Content-Type": types[extname(file)] ?? "application/octet-stream" }).end(body);
  } catch {
    res.writeHead(404, { "Content-Type": types[".html"] }).end(await readFile(join(root, "404.html")));
  }
}).listen(port, () => console.log(`Serving ${root} on http://localhost:${port}`));
