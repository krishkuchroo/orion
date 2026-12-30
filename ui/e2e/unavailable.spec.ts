// The graph database is stopped (the graph endpoints answer 503). Findings come from the run's files,
// so they still render; Ask and Graph each say why they cannot work and what to do, and nothing spins.
import { expect, test } from "@playwright/test";
import { NODEGOAT } from "./ids";

const FX = "/?fx=graph-down";

test("Findings and Finding detail still render", async ({ page }) => {
  await page.goto(`${FX}#/r/${NODEGOAT}/findings`);
  await expect(page.getByRole("list", { name: "Findings" }).getByRole("listitem")).toHaveCount(1); // the tab it opens on: one confirmed finding
  await page.goto(`${FX}#/r/${NODEGOAT}/findings/1`);
  await expect(page.getByRole("heading", { name: "Why it was confirmed" })).toBeVisible();
  await expect(page.locator('.ln[aria-current="true"]').first()).toBeVisible();
});

test("Ask shows the reason and what to do, with no spinner left running", async ({ page }) => {
  await page.goto(`${FX}#/r/${NODEGOAT}/ask`);
  await expect(page.getByText("Neo4j is not reachable, so the graph cannot be read.")).toBeVisible();
  await expect(page.getByText("docker start orion-neo4j")).toBeVisible();
  await expect(page.getByLabel("Your question")).toBeDisabled();
  await expect(page.getByText(/^Loading/)).toHaveCount(0);
  await expect(page.locator(".cursor, [aria-busy='true']")).toHaveCount(0);
});

test("Graph shows the reason and what to do, with no spinner left running", async ({ page }) => {
  await page.goto(`${FX}#/r/${NODEGOAT}/graph`);
  await expect(page.getByText(/graph unavailable: Couldn't connect/).first()).toBeVisible();
  await expect(page.getByText("docker start orion-neo4j").first()).toBeVisible();
  await expect(page.getByText(/^Loading/)).toHaveCount(0);
});

test("Settings says the graph database is not running and how to start it", async ({ page }) => {
  await page.goto(`${FX}#/settings`);
  await expect(page.getByText("Not running")).toBeVisible();
  await expect(page.getByText("docker start orion-neo4j")).toBeVisible();
});
