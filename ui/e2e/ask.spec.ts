import { expect, test } from "@playwright/test";
import { NODEGOAT } from "./ids";

const QUESTION = "Where does request data reach eval?";

test("asking a suggested question streams an answer", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/ask`);
  await page.getByRole("button", { name: QUESTION }).click();
  await expect(page.getByText(/Request data reaches eval\(\) in one place/)).toBeVisible();
  // the steps are folded away under one line; opening it lists them, each still closed
  await page.getByText("2 steps taken").click();
  await expect(page.getByRole("list", { name: "Steps" }).getByRole("listitem")).toHaveCount(2);
  await expect(page.locator(".step-line details[open]")).toHaveCount(0);
});

test("a grounded citation opens the code window", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/ask`);
  await page.getByRole("button", { name: QUESTION }).click();
  await page.getByRole("button", { name: /app\/routes\/contributions\.js:32/ }).click();
  await expect(page.locator(".code-line.marked")).toContainText("eval(req.body.preTax)");
});

test("an ungrounded citation says not verified and is not a link", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/ask`);
  await page.getByRole("button", { name: QUESTION }).click();
  const chip = page.locator(".chip.unverified");
  await expect(chip).toContainText("app/routes/session.js:14");
  await expect(chip).toContainText("not verified");
  expect(await chip.evaluate((el) => el.tagName)).toBe("SPAN");
  await expect(chip.locator("a, button")).toHaveCount(0);
});

test("when the stream is cut short the partial answer stays and Try again is offered", async ({ page }) => {
  await page.goto(`/?fx=stream-cut#/r/${NODEGOAT}/ask`);
  await page.getByRole("button", { name: QUESTION }).click();
  await expect(page.getByText(/The connection to the server was lost/)).toBeVisible();
  await expect(page.getByText(/the contributions handler passes req\.body\.preTax/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  await expect(page.locator(".cursor")).toHaveCount(0);
});

test("with a pinned finding the question box says which finding it is about", async ({ page }) => {
  await page.goto(`/#/r/${NODEGOAT}/ask?finding=2`);
  await expect(page.getByText(/About finding 2: Redirect target is taken from the query string/)).toBeVisible();
  await expect(page.getByPlaceholder("Ask about finding 2")).toBeVisible();
});

test("while the model loads the screen says so", async ({ page }) => {
  await page.goto(`/?fx=model-loading#/r/${NODEGOAT}/ask`);
  await page.getByRole("button", { name: QUESTION }).click();
  await expect(page.getByText("Loading the model")).toBeVisible();
  await expect(page.getByText(/Request data reaches eval\(\) in one place/)).toBeVisible();
  await expect(page.getByText("Loading the model")).toHaveCount(0);
});

test("a remote model shows its notice above the first answer", async ({ page }) => {
  await page.goto(`/?fx=remote-model#/r/${NODEGOAT}/ask`);
  await page.getByRole("button", { name: QUESTION }).click();
  await expect(page.getByText(/Using the remote model gpt-oss-120b at llm\.example\.internal/)).toHaveCount(1);
});

test("Try again keeps the answer that failed and adds the new one below it", async ({ page }) => {
  await page.goto(`/?fx=stream-cut#/r/${NODEGOAT}/ask`);
  await page.getByRole("button", { name: QUESTION }).click();
  await expect(page.getByText(/The connection to the server was lost/)).toBeVisible();
  await page.getByRole("button", { name: "Try again" }).click();
  const turns = page.getByRole("list", { name: "Conversation" }).locator("> li");
  await expect(turns).toHaveCount(2);
  await expect(turns.locator(".turn-q")).toHaveText([QUESTION, QUESTION]);
});
