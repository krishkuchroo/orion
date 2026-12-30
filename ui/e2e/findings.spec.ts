import { expect, test } from "@playwright/test";
import { APISERVER, NODEGOAT } from "./ids";

test("findings is the first screen of a run and shows what matters", async ({ page }) => {
  await page.goto(`/#/r/${APISERVER}/findings`);
  await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
  await expect(page.getByText("5 confirmed")).toBeVisible();
  const first = page.getByRole("list", { name: "Findings" }).getByRole("listitem").first();
  await expect(first.getByText("Confirmed")).toBeVisible();
  await expect(first.getByText(/\.go:\d+/)).toBeVisible();
});

test("a run with no findings says so plainly", async ({ page }) => {
  await page.goto("/#/r/empty/findings");
  await expect(page.getByText("No findings in this run.")).toBeVisible();
  await expect(page.getByRole("main").getByRole("link", { name: "Ask about this repo" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Look at the graph" })).toBeVisible();
});

test("opening a finding shows its code, path and reason", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/findings`);
  await page.getByRole("list", { name: "Findings" }).getByRole("listitem").first().click();
  await expect(page.getByRole("heading", { name: "Why it was confirmed" })).toBeVisible();
  const marked = page.locator(".code-line.marked");
  await expect(marked).toBeVisible();
  await expect(marked).toContainText("eval(req.body.preTax)");
  await expect(page.locator(".steps > li")).toHaveCount(2);
  await expect(page.locator(".steps .role").first()).toHaveText("Source");
  await expect(page.getByRole("link", { name: "Ask about this" })).toBeVisible();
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
  await expect(page.locator(".code-line.marked .tok").first()).toBeVisible();
  expect(scripts.some((u) => /shiki/.test(u))).toBe(true);
});
