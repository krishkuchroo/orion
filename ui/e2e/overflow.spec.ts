// A 180-character file path and a 300-character title at 1024px: nothing is wider than its card,
// and the full text is there on hover.
import { expect, test, type Page } from "@playwright/test";

async function widerThanCard(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    for (const card of document.querySelectorAll<HTMLElement>(".card, .side, .codepane, .dock-in")) {
      const box = card.getBoundingClientRect();
      for (const el of card.querySelectorAll<HTMLElement>("*")) {
        if (el.closest(".code-body, .cb, .log, .step-detail")) continue; // these scroll sideways on purpose
        if (el.closest(".where")) continue; // a long path is cut at its start, so the file name and line stay in view
        const r = el.getBoundingClientRect();
        if (r.width > 0 && (r.right > box.right + 1 || r.left < box.left - 1)) out.push(`${el.tagName}.${el.className}`);
      }
    }
    return out;
  });
}

test.use({ viewport: { width: 1024, height: 768 } });

test("the findings list holds a very long title and path", async ({ page }) => {
  await page.goto("/#/r/long/findings");
  const row = page.getByRole("list", { name: "Findings" }).getByRole("listitem").first();
  await expect(row).toBeVisible();
  expect(await widerThanCard(page)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  expect((await row.locator(".title").getAttribute("title"))!.length).toBeGreaterThanOrEqual(300);
  expect((await row.locator(".where").getAttribute("title"))!.length).toBeGreaterThanOrEqual(180);
});

test("the finding detail holds a very long title and path", async ({ page }) => {
  await page.goto("/#/r/long/findings/1");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  expect(await widerThanCard(page)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  expect((await page.getByRole("heading", { level: 1 }).getAttribute("title"))!.length).toBeGreaterThanOrEqual(300);
});

test("the sidebar holds a very long repo name", async ({ page }) => {
  await page.goto("/#/r/long/findings");
  await expect(page.locator(".repo-name")).toBeVisible();
  expect(await widerThanCard(page)).toEqual([]);
  await expect(page.getByRole("link", { name: "Scan a repo" })).toBeInViewport();
});
