import { test, expect, Page } from "@playwright/test";

const fresh = async (page: Page, hash = "") => {
  await page.addInitScript(() => localStorage.setItem("pv.onboarding.dismissed", "1"));
  await page.goto("/" + hash);
  // the mock always offers an update; close it so it does not cover the page
  const later = page.getByRole("button", { name: "Remind me later" });
  await later.click({ timeout: 5000 }).catch(() => {});
};
const row = (page: Page, name: string) => page.locator("tr", { has: page.locator(".name", { hasText: new RegExp(`^${name.replace(/[.]/g, "\\.")}$`) }) });

test("secrets list renders", async ({ page }) => {
  await fresh(page);
  await expect(row(page, "GITHUB_TOKEN")).toBeVisible();
});

test("add, edit (rename) and delete a secret", async ({ page }) => {
  await fresh(page);
  await page.locator("#open-add").click();
  await page.locator("#name").fill("TEST_KEY.");
  await page.locator("#value").fill("value-12345678");
  await page.locator("#save-secret").click();
  await expect(row(page, "TEST_KEY.")).toBeVisible();

  await row(page, "TEST_KEY.").getByRole("button", { name: "Edit" }).click();
  await expect(page.locator("#sheet-title")).toHaveText("Edit TEST_KEY.");
  await expect(page.locator("#value")).not.toHaveAttribute("required", "");
  await page.locator("#name").fill("TEST_KEY");
  await page.locator("#save-secret").click();
  await expect(row(page, "TEST_KEY")).toBeVisible();
  await expect(row(page, "TEST_KEY.")).toHaveCount(0);

  // renaming onto an existing name is refused
  await row(page, "TEST_KEY").getByRole("button", { name: "Edit" }).click();
  await page.locator("#name").fill("GITHUB_TOKEN");
  await page.locator("#save-secret").click();
  await expect(page.locator("#error")).toContainText("already exists");
  await page.locator("#cancel-add").click();

  // the add sheet is back to normal after an edit
  await page.locator("#open-add").click();
  await expect(page.locator("#sheet-title")).toHaveText("Add secret");
  await expect(page.locator("#value")).toHaveAttribute("required", "");
  await page.locator("#cancel-add").click();

  await row(page, "TEST_KEY").getByRole("button", { name: "Delete TEST_KEY" }).click();
  await row(page, "TEST_KEY").getByRole("button", { name: "Delete", exact: true }).click();
  await expect(row(page, "TEST_KEY")).toHaveCount(0);
});

test("check a backup asks for words when the box is empty", async ({ page }) => {
  await fresh(page, "#backup");
  await page.getByRole("button", { name: "Check a backup" }).click();
  await page.locator("#bk-choose").click();
  await expect(page.locator("#bk-file")).toContainText(".pvbackup");
  await page.locator("#bk-check").click();
  await expect(page.locator("#bk-error")).toHaveText("Type or paste your 24 recovery words.");
});

test("main pages open without errors", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await fresh(page);
  for (const id of ["nav-actions", "nav-ai", "nav-how", "nav-backup", "nav-history", "nav-settings"]) await page.locator(`#${id}`).click();
  expect(errors).toEqual([]);
});

test("command action: Run as me is saved and shown on edit", async ({ page }) => {
  await fresh(page, "#actions");
  await page.getByRole("button", { name: "Edit DEPLOY_PREVIEW" }).click();
  await expect(page.locator("#a-user")).not.toBeChecked();
  await page.locator("#a-user").check();
  await page.locator("#action-form button[type=submit]").click();
  await expect(page.locator("#action-sheet")).toBeHidden();
  await page.getByRole("button", { name: "Edit DEPLOY_PREVIEW" }).click();
  await expect(page.locator("#a-user")).toBeChecked();
});
