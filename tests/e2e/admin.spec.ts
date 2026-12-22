import { execFileSync } from "node:child_process";
import { expect, test, type Page } from "@playwright/test";
import { PASSWORD, fillAuth, newEmail, signUp, signUpAdmin } from "./helpers";

async function runCodeScan(page: Page): Promise<string> {
  await page.goto("/scan");
  await page.getByRole("tab", { name: /Code snippet/ }).click();
  await page.getByRole("button", { name: "Flask handler (Python)" }).click();
  // The example loads lazily; the field is required, so submitting early is blocked by the browser.
  await expect(page.getByLabel("Source code")).toHaveValue(/pickle\.loads/);
  await page.getByRole("button", { name: "Run scan" }).click();
  await page.waitForURL(/\/scans\/[a-z0-9]+$/);
  return page.url().split("/").pop()!;
}

test.describe("admin access", () => {
  test("is hidden from regular users", async ({ page }) => {
    await signUp(page);
    await expect(page.getByRole("navigation", { name: "Primary" }).getByRole("link", { name: "Admin" })).toHaveCount(0);
    for (const path of ["/admin", "/admin/users", "/admin/scans", "/admin/audit", "/admin/settings", "/settings"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { name: "Admin", level: 1 }), path).toHaveCount(0);
      await expect(page.getByText(/not found/i).first(), path).toBeVisible();
    }
  });

  test("redirects signed-out visitors to sign in, then back to the page they wanted", async ({ page }) => {
    await page.goto("/admin/users");
    await expect(page).toHaveURL(/\/\?auth=signin&next=%2Fadmin%2Fusers$/);
    await expect(page.getByRole("heading", { name: "Admin", level: 1 })).toHaveCount(0);
  });
});

test.describe("admin dashboard", () => {
  test("sees every user's scans and can delete one", async ({ browser }) => {
    const alice = await browser.newPage();
    const aliceEmail = await signUp(alice);
    const scanId = await runCodeScan(alice);

    const admin = await browser.newPage();
    await signUpAdmin(admin);
    await admin.goto("/admin");
    await expect(admin.getByRole("heading", { name: "Admin", level: 1 })).toBeVisible();
    await expect(admin.getByRole("link", { name: "Admin" })).toHaveAttribute("aria-current", "page");
    await expect(admin.getByRole("term").filter({ hasText: /^Accounts$/ })).toBeVisible();

    // Find Alice's scan by her email.
    await admin.goto(`/admin/scans?q=${encodeURIComponent(aliceEmail)}`);
    const row = admin.getByRole("row").filter({ hasText: aliceEmail });
    await expect(row).toHaveCount(1);
    await row.getByRole("link").first().click();
    await expect(admin).toHaveURL(new RegExp(`/admin/scans/${scanId}$`));
    await expect(admin.getByText("Admin view, read-only.")).toBeVisible();
    await expect(admin.getByRole("link", { name: aliceEmail })).toBeVisible();

    // Two-step delete: the first press only asks.
    await admin.getByRole("button", { name: "Delete scan" }).click();
    const confirm = admin.getByRole("button", { name: "Delete permanently" });
    await expect(confirm).toBeFocused();
    await confirm.click();
    await expect(admin).toHaveURL(/\/admin\/scans\?deleted=1$/);
    await expect(admin.getByRole("status").filter({ hasText: "Scan deleted." })).toBeVisible();

    // Gone for Alice too, and recorded in the audit log.
    expect((await alice.request.get(`/api/scans/${scanId}`)).status()).toBe(404);
    await admin.goto("/admin/audit");
    await expect(admin.getByRole("row").filter({ hasText: "Deleted scan" }).filter({ hasText: `owner=${aliceEmail}` })).toHaveCount(1);
    await alice.close();
    await admin.close();
  });

  test("suspends, reactivates, promotes and deletes an account", async ({ browser }) => {
    const bob = await browser.newPage();
    const bobEmail = await signUp(bob);

    const admin = await browser.newPage();
    const adminEmail = await signUpAdmin(admin);

    await admin.goto(`/admin/users?q=${encodeURIComponent(bobEmail)}`);
    await admin.getByRole("link", { name: bobEmail, exact: true }).click();
    await expect(admin.getByRole("heading", { name: bobEmail })).toBeVisible();

    // Suspend: Bob is signed out immediately and cannot sign back in.
    await admin.getByRole("button", { name: "Suspend account" }).click();
    await admin.getByRole("button", { name: "Suspend account" }).click(); // confirm
    await expect(admin.getByRole("status").filter({ hasText: "is suspended" })).toBeVisible();
    await expect(admin.getByText("Suspended", { exact: true })).toBeVisible();
    await bob.goto("/scan");
    await expect(bob).toHaveURL(/[?&]auth=signin/);
    await fillAuth(bob, bobEmail, "Sign in");
    await expect(bob.getByText("This account is suspended.", { exact: false })).toBeVisible();

    await admin.getByRole("button", { name: "Reactivate account" }).click();
    await expect(admin.getByRole("status").filter({ hasText: "can sign in again" })).toBeVisible();
    await fillAuth(bob, bobEmail, "Sign in");
    await expect(bob).toHaveURL(/\/scan$/);

    // Promote: Bob gets the Admin link on his next page load.
    await admin.getByRole("button", { name: "Make admin" }).click();
    await admin.getByRole("button", { name: "Make admin" }).click(); // confirm
    await expect(admin.getByRole("status").filter({ hasText: "is now an admin" })).toBeVisible();
    await bob.reload();
    await expect(bob.getByRole("link", { name: "Admin" })).toBeVisible();

    // An admin cannot act on their own account.
    await admin.goto(`/admin/users?q=${encodeURIComponent(adminEmail)}`);
    await admin.getByRole("link", { name: adminEmail, exact: true }).click();
    await expect(admin.getByText("This is your account.")).toBeVisible();
    await expect(admin.getByRole("button", { name: "Delete account" })).toHaveCount(0);

    // Delete Bob.
    await admin.goto(`/admin/users?q=${encodeURIComponent(bobEmail)}`);
    await admin.getByRole("link", { name: bobEmail, exact: true }).click();
    await admin.getByRole("button", { name: "Delete account" }).click();
    await admin.getByRole("button", { name: "Delete permanently" }).click();
    await expect(admin).toHaveURL(/\/admin\/users\?deleted=1$/);
    await bob.reload();
    await expect(bob).toHaveURL(/[?&]auth=signin/);

    await admin.goto("/admin/audit");
    for (const action of ["Suspended account", "Reactivated account", "Changed role", "Deleted account"]) {
      await expect(admin.getByRole("row").filter({ hasText: action }).filter({ hasText: bobEmail }).first(), action).toBeVisible();
    }
    await bob.close();
    await admin.close();
  });

  test("creates an account and resets its password", async ({ page }) => {
    await signUpAdmin(page);
    await page.goto("/admin/users");
    await page.getByText("Create an account").click();
    const email = newEmail();
    const emailField = page.getByRole("textbox", { name: "Email", exact: true });
    await emailField.fill(email);
    await page.getByLabel("Temporary password").fill("short");
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByLabel("Temporary password")).toHaveAttribute("aria-invalid", "true");
    await expect(emailField).toHaveValue(email);
    await page.getByLabel("Temporary password").fill(PASSWORD);
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByRole("status").filter({ hasText: `Created ${email}` })).toBeVisible();

    await page.goto(`/admin/users?q=${encodeURIComponent(email)}`);
    await page.getByRole("link", { name: email, exact: true }).click();
    await page.getByLabel("New password").fill("a-brand-new-password");
    await page.getByRole("button", { name: "Set password" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Password changed." })).toBeVisible();

    // The new user can sign in with the reset password.
    const ctx = await page.context().browser()!.newContext();
    const user = await ctx.newPage();
    await user.goto("/?auth=signin");
    await user.getByLabel("Email").fill(email);
    await user.getByLabel("Password").fill("a-brand-new-password");
    await user.getByRole("button", { name: "Sign in" }).click();
    await expect(user).toHaveURL(/\/scan$/);
    await ctx.close();
  });

  test("settings moved into the admin area and never shows secret values", async ({ page }) => {
    await signUpAdmin(page);
    await page.goto("/settings");
    await expect(page).toHaveURL(/\/admin\/settings$/);
    await expect(page.getByRole("heading", { name: "Rate limits" })).toBeVisible();
    await expect(page.locator("body")).not.toContainText(process.env.VERIFY_TOKEN_SECRET ?? "__never__");
  });
});

test.describe("account", () => {
  test("changes the password and signs in with the new one", async ({ page }) => {
    const email = await signUp(page);
    await page.getByRole("link", { name: /Account/ }).click();
    await expect(page.getByRole("heading", { name: "Account", level: 1 })).toBeVisible();
    await page.getByLabel("Current password").fill("not-my-password");
    await page.getByLabel("New password").fill("another-password-456");
    await page.getByRole("button", { name: "Change password" }).click();
    await expect(page.getByText("That is not your current password.")).toBeVisible();

    await page.getByLabel("Current password").fill(PASSWORD);
    await page.getByLabel("New password").fill("another-password-456");
    await page.getByRole("button", { name: "Change password" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Password changed." })).toBeVisible();

    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await page.goto("/?auth=signin");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill("another-password-456");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(/\/scan$/);
  });
});

test.describe("admin:create script", () => {
  test("creates an admin who can sign in", async ({ page }) => {
    const email = newEmail();
    const out = execFileSync(process.execPath, ["node_modules/tsx/dist/cli.mjs", "scripts/create-admin.ts", email], {
      env: { ...process.env, ADMIN_PASSWORD: PASSWORD },
      encoding: "utf8",
    });
    expect(out).toContain(`Created admin ${email}`);
    expect(out).not.toContain(PASSWORD); // a supplied password is never echoed
    await page.goto("/?auth=signin&next=%2Fadmin");
    await fillAuth(page, email, "Sign in");
    await expect(page).toHaveURL(/\/admin$/);
    await expect(page.getByRole("heading", { name: "Admin", level: 1 })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Last 30 days" })).toBeVisible();

    // With no page to return to, an admin lands on the dashboard (normal users land on the scanner).
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.goto("/?auth=signin");
    await fillAuth(page, email, "Sign in");
    await expect(page).toHaveURL(/\/admin$/);
  });
});
