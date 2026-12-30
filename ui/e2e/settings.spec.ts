import { expect, test } from "@playwright/test";

test("with a local model the badge reads Local and Settings shows its path", async ({ page }) => {
  await page.goto("/#/settings");
  await expect(page.locator(".model-badge").getByText("Local: qwen3.5-4b-4bit-local")).toBeVisible();
  await expect(page.getByText("~/.cache/orion/models/qwen3.5-4b-4bit-local")).toBeVisible();
});

test("with a remote model the dot on the badge is in the warning colour and Settings says where code is sent", async ({ page }) => {
  await page.goto("/?fx=remote-model#/settings");
  const badge = page.locator(".model-badge");
  await expect(badge).toHaveText("Remote: gpt-oss-120b");
  await expect(badge).toHaveClass(/remote/);
  const warn = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--unclear").trim());
  const colour = await badge.locator(".dot").evaluate((el) => getComputedStyle(el).backgroundColor);
  const expected = await page.evaluate((hex) => {
    const d = document.createElement("div");
    d.style.color = hex;
    document.body.append(d);
    const c = getComputedStyle(d).color;
    d.remove();
    return c;
  }, warn);
  expect(colour).toBe(expected);
  await expect(page.getByTestId("where")).toContainText("Code from the repo is sent to llm.example.internal");
});

test("Settings names the variables that change the model and has no input for a key", async ({ page }) => {
  await page.goto("/#/settings");
  await page.getByText("Change the model").click();
  for (const name of ["ORION_LLM_PATH", "ORION_LLM_BASE_URL", "ORION_LLM_MODEL", "ORION_LLM_API_KEY"]) {
    await expect(page.getByText(name, { exact: true })).toBeVisible();
  }
  await expect(page.locator("main input, main textarea, main select")).toHaveCount(0);
});

test("the older model shape reads Model: not reported and nothing breaks", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto("/?fx=old-model#/settings");
  await expect(page.locator(".model-badge")).toHaveText("Model: not reported");
  await expect(page.getByRole("heading", { name: "What Orion needs" })).toBeVisible();
  expect(errors).toEqual([]);
});
