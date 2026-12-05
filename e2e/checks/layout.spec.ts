// Every page lines up with the header, so content does not jump sideways between pages.

import { mockAll, PAGES, REPORTS } from "../scenarios";
import { expect, overall, pageEdges, test } from "../test";

test("every page uses the same content edges at desktop width", async ({ page }) => {
  await mockAll(page);
  const edges = new Set<string>();
  for (const url of [...PAGES, ...REPORTS]) {
    await page.goto(url);
    if (REPORTS.includes(url)) await expect(overall(page)).toBeVisible();
    for (const e of await pageEdges(page)) edges.add(`${e} on ${url}`);
  }
  expect([...new Set([...edges].map((e) => e.split(" ")[0]))], [...edges].join("\n")).toHaveLength(1);
});
