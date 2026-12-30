// One path through every screen, in fixtures mode, saving a screenshot of each at 1024px and 1440px
// in both themes into docs/notes/ui-new-day/. Also the keyboard checks: every control is reachable
// by Tab and shows a focus ring, lists are real lists, and headings are in order.
import { expect, test, type Page } from "@playwright/test";
import { NODEGOAT, REVIEW } from "./ids";

const OUT = "../docs/notes/ui-new-day";
const SCREENS: [string, string, (page: Page) => Promise<unknown>][] = [
  ["home", "/#/", (p) => expect(p.getByRole("list", { name: "Runs" })).toBeVisible()],
  ["findings", `/#/r/${NODEGOAT}/findings`, (p) => expect(p.getByRole("list", { name: "Findings" })).toBeVisible()],
  ["finding", `/#/r/${NODEGOAT}/findings/1`, (p) => expect(p.locator(".code-line.marked")).toBeVisible()],
  [
    "ask",
    `/#/r/${NODEGOAT}/ask`,
    async (p) => {
      await p.getByRole("button", { name: "Where does request data reach eval?" }).click();
      await expect(p.locator(".chip.unverified")).toBeVisible();
    },
  ],
  ["graph", `/#/r/${NODEGOAT}/graph?path=app%2Froutes&flow=F0`, (p) => expect(p.locator(".flow-canvas canvas").first()).toBeVisible()],
  ["reviews", "/#/reviews", (p) => expect(p.getByRole("list", { name: "Reviews" })).toBeVisible()],
  ["review", `/#/reviews/${REVIEW}`, (p) => expect(p.getByRole("list", { name: "Changes, most severe first" })).toBeVisible()],
  ["scan", `/#/r/${NODEGOAT}/scan`, (p) => expect(p.getByTestId("scan-state")).toContainText("Scan finished")],
  ["settings", "/#/settings", (p) => expect(p.getByRole("heading", { name: "What Orion needs" })).toBeVisible()],
];

for (const width of [1024, 1440]) {
  for (const scheme of ["light", "dark"] as const) {
    test(`walk every screen at ${width}px, ${scheme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({ colorScheme: scheme });
      for (const [name, url, ready] of SCREENS) {
        await page.goto(url);
        await ready(page);
        // nothing is wider than the window
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
        await page.screenshot({ path: `${OUT}/${name}-${width}-${scheme}.png`, fullPage: true });
      }
    });
  }
}

test("every control is reachable by Tab and shows a focus ring", async ({ page }) => {
  for (const [, url, ready] of SCREENS) {
    await page.goto(url);
    await ready(page);
    const wanted = await page.locator("a[href], button:not([disabled]), input:not([disabled]), textarea:not([disabled]), summary, [tabindex='0']").count();
    const seen = new Set<string>();
    for (let i = 0; i < wanted + 5; i++) {
      await page.keyboard.press("Tab");
      const info = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return null;
        const s = getComputedStyle(el);
        const ring = s.outlineStyle !== "none" && parseFloat(s.outlineWidth) > 0;
        const glow = s.boxShadow !== "none" || (el.parentElement ? getComputedStyle(el.closest(".ask-box, .option") ?? el).boxShadow !== "none" : false);
        el.dataset.tabSeen ??= String(Math.random());
        return { id: el.dataset.tabSeen, ring: ring || glow, what: `${el.tagName} ${el.textContent?.slice(0, 40)}` };
      });
      if (!info) continue;
      expect(info.ring, `no focus ring on ${info.what} at ${url}`).toBe(true);
      seen.add(info.id);
    }
    expect(seen.size, `controls reached by Tab at ${url}`).toBe(wanted);
  }
});

test("lists are real lists and headings are in order", async ({ page }) => {
  for (const [, url, ready] of SCREENS) {
    await page.goto(url);
    await ready(page);
    expect(await page.locator("h1").count(), `one h1 at ${url}`).toBe(1);
    const levels = await page.locator("h1, h2, h3").evaluateAll((hs) => hs.map((h) => Number(h.tagName[1])));
    levels.reduce((prev, level) => {
      expect(level - prev, `heading levels at ${url}: ${levels.join(" ")}`).toBeLessThanOrEqual(1);
      return level;
    }, 0);
    for (const rows of await page.locator(".rows, .steps, .phases, .zoom-grid, .answer-steps, .nav").all()) {
      expect(["UL", "OL"]).toContain(await rows.evaluate((el) => el.tagName));
    }
  }
});
