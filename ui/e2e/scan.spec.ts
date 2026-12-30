import { expect, test } from "@playwright/test";
import { APISERVER, NODEGOAT, RUNNING } from "./ids";

test("entering a path shows the detected language and only the available engines", async ({ page }) => {
  await page.goto("/#/");
  await page.getByLabel("Folder on this machine, or a git address").fill("~/code/NodeGoat");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByTestId("detected")).toContainText("JavaScript");
  await expect(page.getByRole("radio", { name: /Claude agents/ })).toBeEnabled();
  const lm = page.getByRole("radio", { name: /Local model/ });
  await expect(lm).toBeDisabled();
  await expect(page.locator("label.option.off")).toContainText("Not available: model not found at");
});

test("Start opens the scan screen with live phases, and Stop asks before it stops", async ({ page }) => {
  await page.goto("/#/");
  await page.getByLabel("Folder on this machine, or a git address").fill("~/code/NodeGoat");
  await page.getByRole("button", { name: "Check" }).click();
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page).toHaveURL(new RegExp(`#/r/${RUNNING}/scan$`));
  await expect(page.locator('[data-phase="build"]')).toHaveAttribute("data-state", "done");
  await expect(page.locator('[data-phase="discover"]')).toHaveAttribute("data-state", "running");
  await expect(page.locator('[data-phase="verify"]')).toHaveAttribute("data-state", "waiting");
  await page.getByRole("button", { name: "Stop scan" }).click();
  await expect(page.getByText(/Stop this scan\?/)).toBeVisible();
  await expect(page.getByTestId("scan-state")).toContainText("Scan in progress");
  await page.getByRole("button", { name: "Yes, stop it" }).click();
  await expect(page.getByTestId("scan-state")).toContainText("Stopped");
});

test("while a scan runs the sidebar says so, Start is disabled with the reason, and other runs still open", async ({ page }) => {
  await page.goto("/?fx=scanning#/");
  const pill = page.getByRole("link", { name: /Scanning NodeGoat/ });
  await expect(pill).toBeVisible();
  await page.getByLabel("Folder on this machine, or a git address").fill("~/code/NodeGoat");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByRole("button", { name: "Start scan" })).toBeDisabled();
  await expect(page.getByText(/A scan is already running/)).toBeVisible();
  await page.goto(`/?fx=scanning#/r/${APISERVER}/findings`);
  await expect(page.getByRole("button", { name: /Confirmed 5/ })).toBeVisible();
  await pill.click();
  await expect(page.getByTestId("scan-state")).toContainText("Scan in progress");
});

test("when the scan has finished the screen offers See findings", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/scan`);
  await expect(page.getByTestId("scan-state")).toContainText("Scan finished");
  await expect(page.getByText(/The scan itself did not fail/)).toBeVisible(); // the overlay failure is a warning
  await page.getByRole("link", { name: "See findings" }).first().click();
  await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
});
