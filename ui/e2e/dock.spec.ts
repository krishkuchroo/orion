// The Ask box is docked at the bottom of every screen but Ask itself, where the question box is the screen.
import { expect, test, type Page } from "@playwright/test";
import { NODEGOAT, REVIEW } from "./ids";

const QUESTION = "Where does request data reach eval?";
const dock = (page: Page) => page.getByRole("region", { name: "Ask" });

test("the Ask box is in view on every screen", async ({ page }) => {
  for (const url of ["/#/", `/#/r/${NODEGOAT}/findings`, `/#/r/${NODEGOAT}/findings/1`, `/#/r/${NODEGOAT}/graph`, "/#/reviews", `/#/reviews/${REVIEW}`, `/#/r/${NODEGOAT}/scan`, "/#/settings"]) {
    await page.goto(url);
    await expect(dock(page).getByLabel("Your question"), url).toBeInViewport();
  }
  await page.goto(`/#/r/${NODEGOAT}/ask`);
  await expect(page.getByRole("heading", { name: "Ask" })).toBeVisible();
  await expect(dock(page)).toHaveCount(0);
  await expect(page.getByLabel("Your question")).toBeInViewport();
});

test("a question typed on the findings screen is asked in the Ask screen", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/findings`);
  await dock(page).getByLabel("Your question").fill(QUESTION);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`#/r/${NODEGOAT}/ask$`));
  await expect(page.getByText(/Request data reaches eval\(\) in one place/)).toBeVisible();
  await expect(page.getByRole("list", { name: "Conversation" }).locator(".turn-q")).toHaveText([QUESTION]);
});

test("on a finding, one click on a suggested question asks about that finding", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/findings/2`);
  await expect(dock(page).getByPlaceholder("Ask about this finding")).toBeVisible();
  await dock(page).locator(".suggestion").first().click();
  await expect(page).toHaveURL(new RegExp(`#/r/${NODEGOAT}/ask\\?finding=2$`));
  await expect(page.getByText(/About finding 2/)).toBeVisible();
  await expect(page.getByRole("list", { name: "Conversation" }).locator(".turn-q")).toHaveCount(1);
});

test("the slash key puts the cursor in the Ask box", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/findings`);
  await expect(page.getByRole("list", { name: "Findings" })).toBeVisible();
  await page.keyboard.press("/");
  await expect(dock(page).getByLabel("Your question")).toBeFocused();
  await expect(dock(page).getByLabel("Your question")).toHaveValue("");
});

test("with no run open the Ask box says what to do", async ({ page }) => {
  await page.goto("/#/settings");
  await expect(dock(page).getByLabel("Your question")).toBeDisabled();
  await expect(dock(page).getByRole("link", { name: "See runs" })).toBeVisible();
});
