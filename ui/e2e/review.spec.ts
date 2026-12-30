import { expect, test } from "@playwright/test";
import { EMPTY_REVIEW, REVIEW } from "./ids";

test("the list shows each review's base, head, time and counts", async ({ page }) => {
  await page.goto("/#/reviews");
  const first = page.getByRole("list", { name: "Reviews" }).getByRole("listitem").first();
  await expect(first).toContainText("main to feature/export");
  await expect(first).toContainText("2026");
  await expect(first).toContainText("1 new data flow to a sink");
});

test("the detail shows changes ranked by severity with file:line", async ({ page }) => {
  await page.goto(`/#/reviews/${REVIEW}`);
  const rows = page.getByRole("list", { name: "Changes, most severe first" }).getByRole("listitem");
  await expect(rows).toHaveCount(4);
  await expect(rows.locator(".tag")).toHaveText(["High", "High", "Medium", "Low"]);
  await expect(rows.first()).toContainText("routes/export.js:42");
});

test("a change with an explanation shows it, and a review with no model says why there is none", async ({ page }) => {
  await page.goto(`/#/reviews/${REVIEW}`);
  await expect(page.getByText(/Anyone who can call the route can run commands/)).toBeVisible();
  // a change with no explanation says why when it is opened
  const third = page.getByRole("list", { name: "Changes, most severe first" }).getByRole("listitem").nth(2);
  await third.locator("summary").click();
  await expect(third).toContainText("No explanation was recorded for this change.");
  await page.goto(`/#/reviews/${EMPTY_REVIEW}`);
  await page.getByText("How it was made").click();
  await expect(page.getByText("None: no model was configured")).toBeVisible();
  await expect(page.getByText("Not everything could be compared.")).toBeVisible();
});

test("a review with zero changes says so", async ({ page }) => {
  await page.goto(`/#/reviews/${EMPTY_REVIEW}`);
  await expect(page.getByText("No security-relevant changes.")).toBeVisible();
});

test("with no reviews the screen shows the command", async ({ page }) => {
  await page.goto("/?fx=no-reviews#/reviews");
  await expect(page.getByText("orion review --base <ref> --head <ref>")).toBeVisible();
});
