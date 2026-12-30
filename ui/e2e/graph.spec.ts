import { expect, test } from "@playwright/test";
import { APISERVER, NODEGOAT } from "./ids";

test("opens on the repo with its summary line and one card per child", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/graph`);
  const summary = page.getByLabel("Summary of this level");
  await expect(summary).toContainText("468 functions");
  await expect(summary).toContainText("21 routes, 8 without a guard, 1 with guards unknown");
  await expect(page.getByRole("list", { name: "Inside this level" }).getByRole("listitem")).toHaveCount(4);
});

test("a card shows its counts", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/graph`);
  const card = page.getByRole("list", { name: "Inside this level" }).getByRole("listitem").first();
  for (const text of ["22 entry points", "55 sinks", "209 flows", "22 with guards unknown"]) await expect(card).toContainText(text);
  await expect(card).not.toContainText("without a guard"); // unknown is never shown as unguarded
});

test("clicking a folder card updates the breadcrumb and the cards, and a breadcrumb part goes back up", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/graph`);
  await page.getByRole("button", { name: /Folder\s*app/ }).click();
  const crumbs = page.getByRole("navigation", { name: "Where you are" });
  await expect(crumbs.locator('[aria-current="page"]')).toHaveText("app");
  await expect(page.getByRole("button", { name: /Folder\s*routes/ })).toBeVisible();
  await crumbs.getByRole("button", { name: "NodeGoat" }).click();
  await expect(page.getByRole("button", { name: /File\s*server\.js/ })).toBeVisible();
});

test("picking a flow draws its path as cards joined by arrows", async ({ page }) => {
  const scripts: string[] = [];
  page.on("request", (r) => r.resourceType() === "script" && scripts.push(r.url()));
  await page.goto(`/#/r/${NODEGOAT}/graph`);
  await expect(page.getByRole("list", { name: "Flows" })).toBeVisible();
  expect(scripts.some((u) => /cytoscape/.test(u))).toBe(false); // the graph library has not loaded yet
  await page.getByRole("button", { name: /^F0/ }).click();
  const panel = page.getByLabel("Flow F0");
  await expect(panel.locator(".flow-canvas canvas").first()).toBeVisible();
  expect(scripts.some((u) => /cytoscape/.test(u))).toBe(true);
  await expect(panel.locator(".steps > li")).toHaveCount(3);
  const sink = panel.locator(".steps > li").last();
  await expect(sink).toContainText("Sink");
  await expect(sink).toContainText("app/routes/contributions.js:32");
  await expect(sink).toContainText("eval(req.body.preTax)");
  await expect(panel.getByLabel("Legend")).toBeVisible();
  await expect(panel.getByRole("button", { name: "Zoom in" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Fit" })).toBeVisible();
});

test("a 409 from the server shows the server's text and the rebuild command", async ({ page }) => {
  await page.goto(`/#/r/${APISERVER}/graph`);
  await expect(page.getByText(/this scan has no security overlay/)).toBeVisible();
  await expect(page.getByText("orion scan <repo>", { exact: true })).toBeVisible();
});
