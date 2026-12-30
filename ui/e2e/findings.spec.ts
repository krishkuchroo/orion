import { expect, test } from "@playwright/test";
import { APISERVER, NODEGOAT } from "./ids";

test("findings is the first screen of a run and shows what matters", async ({ page }) => {
  await page.goto(`/#/r/${APISERVER}/findings`);
  await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
  // it opens on what was confirmed; the other verdicts are one click away
  await expect(page.getByRole("button", { name: /Confirmed 5/ })).toHaveAttribute("aria-pressed", "true");
  const rows = page.getByRole("list", { name: "Findings" }).getByRole("listitem");
  await expect(rows).toHaveCount(5);
  const first = rows.first();
  await expect(first.locator(".sev")).toHaveAttribute("title", "Confirmed");
  await expect(first.getByText(/\.go:\d+/)).toBeVisible();
});

test("a run with no findings says so plainly", async ({ page }) => {
  await page.goto("/#/r/empty/findings");
  await expect(page.getByText("No findings in this run.")).toBeVisible();
  await expect(page.getByPlaceholder("Ask about this repo")).toBeVisible();
  await expect(page.getByRole("link", { name: "Look at the graph" })).toBeVisible();
});

test("opening a finding shows its code, path and reason", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/findings`);
  await page.getByRole("list", { name: "Findings" }).getByRole("listitem").first().click();
  await expect(page.getByRole("heading", { name: "Why it was confirmed" })).toBeVisible();
  const marked = page.locator(".ln.sink");
  await expect(marked).toBeVisible();
  await expect(marked).toContainText("eval(req.body.preTax)");
  const steps = page.getByRole("list", { name: "Steps of the path" }).getByRole("listitem");
  await expect(steps).toHaveCount(2);
  await expect(steps.locator(".role")).toHaveText(["Source", "Sink"]);
  // every step has a label in the code, and the issue is noted under the last one
  await expect(page.locator(".cb .note.source")).toContainText("Source");
  await expect(page.locator(".cb .note.sink")).toContainText("Sink");
  await expect(page.locator(".cb .note.gap")).toContainText("Request body is passed to eval");
  await expect(page.getByPlaceholder("Ask about this finding")).toBeVisible();
});

test("a finding with no location says the location was not recorded", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/findings/3`);
  await expect(page.getByText(/The location was not recorded for this finding/)).toBeVisible();
});

test("the code highlighter loads only when a code window is shown", async ({ page }) => {
  const scripts: string[] = [];
  page.on("request", (r) => r.resourceType() === "script" && scripts.push(r.url()));
  await page.goto(`/#/r/${NODEGOAT}/findings`);
  await expect(page.getByRole("list", { name: "Findings" })).toBeVisible();
  expect(scripts.some((u) => /shiki/.test(u))).toBe(false);
  await page.goto(`/#/r/${NODEGOAT}/findings/1`);
  await expect(page.locator(".ln.sink .tok").first()).toBeVisible();
  expect(scripts.some((u) => /shiki/.test(u))).toBe(true);
});

test("the verdict tabs filter the list, and All shows every finding in the server's order", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/findings`);
  const rows = page.getByRole("list", { name: "Findings" }).getByRole("listitem");
  await expect(rows).toHaveCount(1);
  await page.getByRole("button", { name: /^Unclear/ }).click();
  await expect(rows).toHaveCount(2);
  await page.getByRole("button", { name: /^All/ }).click();
  await expect(rows.locator(".sev")).toHaveCount(5);
  expect(await rows.locator(".sev").evaluateAll((els) => els.map((e) => e.getAttribute("title")))).toEqual(["Confirmed", "Unclear", "Unclear", "Rejected", "Check failed"]);
});

test("picking a step jumps to its line in the code, and the numbers match", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 520 }); // short, so the line has to be scrolled to
  await page.goto(`/#/r/${NODEGOAT}/findings/1`);
  const steps = page.getByRole("list", { name: "Steps of the path" }).getByRole("listitem");
  await expect(page.locator(".ln.sink")).toBeVisible();
  for (const [i, role] of [[0, "source"], [1, "sink"]] as const) {
    const n = await steps.nth(i).locator(".n").textContent();
    await expect(page.locator(`.ln.${role} .mk`)).toHaveText(n!);
    await steps.nth(i).getByRole("button").click();
    await expect(page.locator(`.ln.${role}`)).toHaveClass(/flash/);
    await expect(page.locator(`.ln.${role}`)).toBeInViewport();
  }
});

test("Previous and Next move between findings in the list's order", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/findings/1`);
  await expect(page.getByRole("link", { name: "Next" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Previous" })).toHaveCount(0);
  await page.getByRole("link", { name: "Next" }).click();
  await expect(page).toHaveURL(/findings\/2$/);
  await expect(page.getByText("Finding 2 of 5")).toBeVisible();
  await page.getByRole("link", { name: "Previous" }).click();
  await expect(page).toHaveURL(/findings\/1$/);
});
