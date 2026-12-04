// Sends every URL in the built sitemap to IndexNow, which shares it with
// Bing, Yandex, Naver, Seznam and Yep. Google does not use IndexNow.
//
// Usage, after the new build is deployed:
//   npm run build && npm run indexnow             # submit
//   npm run indexnow -- --dry-run                 # print what would be sent
import { readFileSync, readdirSync } from "node:fs";

const keyFile = readdirSync("public").find((f) => /^[a-f0-9]{32}\.txt$/.test(f));
if (!keyFile) throw new Error("No IndexNow key file (public/<32 hex chars>.txt) found.");
const key = readFileSync(`public/${keyFile}`, "utf8").trim();

// The Vercel adapter puts the static files in dist/client/.
const dir = "dist/client";
const urls = readdirSync(dir)
  .filter((f) => /^sitemap-\d+\.xml$/.test(f))
  .flatMap((f) => [...readFileSync(`${dir}/${f}`, "utf8").matchAll(/<loc>(.*?)<\/loc>/g)].map((m) => m[1]));
if (urls.length === 0) throw new Error(`No URLs in ${dir}/sitemap-*.xml. Run \`npm run build\` first.`);

const { origin, host } = new URL(urls[0]);
const keyLocation = `${origin}/${keyFile}`;
const body = { host, key, keyLocation, urlList: urls };

if (process.argv.includes("--dry-run")) {
  console.log(JSON.stringify(body, null, 2));
  process.exit(0);
}

// IndexNow rejects submissions (403) when the key file is not live, so check first.
const live = await fetch(keyLocation)
  .then((r) => (r.ok ? r.text() : ""))
  .catch(() => "");
if (live.trim() !== key) {
  console.error(`The key file is not live at ${keyLocation}. Deploy the site first, then run this again.`);
  process.exit(1);
}

const res = await fetch("https://api.indexnow.org/indexnow", {
  method: "POST",
  headers: { "Content-Type": "application/json; charset=utf-8" },
  body: JSON.stringify(body),
});
const meaning = { 200: "accepted", 202: "accepted, key check pending", 400: "bad request", 403: "key not valid", 422: "URLs do not match the host", 429: "too many requests" };
console.log(`IndexNow: HTTP ${res.status} (${meaning[res.status] ?? "unexpected"}) for ${urls.length} URL(s).`);
if (!res.ok) process.exit(1);
