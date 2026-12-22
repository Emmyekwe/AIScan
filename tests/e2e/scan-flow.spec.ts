import { expect, test } from "@playwright/test";
import { fillAuth, newEmail, signUp } from "./helpers";

test.describe("home page", () => {
  test("explains the app and asks visitors to sign in before scanning", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveTitle(/ScanAI/);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.getByRole("heading", { name: "How to use it" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Three things you can scan" })).toBeVisible();

    // The hero shows a real finding from the bundled example, with no key-shaped text.
    const demo = page.getByRole("figure");
    await expect(demo.getByText("Model output reaches code or shell execution")).toBeVisible();
    await expect(demo.getByText("(flagged by ScanAI)")).toBeAttached(); // non-visual cue on the flagged line
    await expect(page.locator("body")).not.toContainText("Zq3xV9mK2pL7wR4tY8uN1bC6dF0gH5jA");

    // Signed out, "Try a scan" lands on sign-in and remembers where it was going.
    await page.getByRole("link", { name: "Try a scan" }).first().click();
    await expect(page).toHaveURL(/\/\?auth=signin&next=%2Fscan$/);
    await expect(page.getByRole("heading", { name: "Sign in to ScanAI" })).toBeVisible();

    // Switching to sign-up keeps the destination, and a new account goes straight to the scanner.
    await page.getByRole("link", { name: "Create an account" }).click();
    await expect(page).toHaveURL(/\/\?auth=signup&next=%2Fscan$/);
    const email = newEmail();
    await fillAuth(page, email, "Create account");
    await expect(page).toHaveURL(/\/scan$/);
    await expect(page.getByRole("heading", { name: "Scan an AI application" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Scan", exact: true })).toHaveAttribute("aria-current", "page");
    await expect(page.getByText(/^No scans yet/)).toBeVisible();

    // Sign out, then back in.
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
    await page.goto("/scan");
    await expect(page).toHaveURL(/[?&]auth=signin/);
    await fillAuth(page, email, "Sign in");
    await expect(page).toHaveURL(/\/scan$/);
  });
});

test.describe("sign-in modal", () => {
  test("opens over the current page, keeps old links working and closes with Esc", async ({ page }) => {
    // The old /signin URL now redirects to the modal and keeps next=.
    await page.goto("/signin?next=%2Fscan");
    // Next appends the old query after the redirect's own, so check the parameters, not their order.
    await expect.poll(() => Object.fromEntries(new URL(page.url()).searchParams)).toEqual({ auth: "signin", next: "/scan" });
    const dialog = page.getByRole("dialog", { name: "Sign in to ScanAI" });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByLabel("Email")).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(page).toHaveURL(/\/$/);

    // From the header on another page, it opens over that page and the close button returns to it.
    await page.goto("/rules");
    await page.getByRole("link", { name: "Sign in" }).click();
    await expect(page).toHaveURL(/\/rules\?auth=signin$/);
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Close" }).click();
    await expect(page).toHaveURL(/\/rules$/);
  });
});

test.describe("accounts", () => {
  test("shows field errors and does not reveal which part was wrong", async ({ page }) => {
    const email = await signUp(page);
    await page.getByRole("button", { name: "Sign out" }).click();

    await page.goto("/?auth=signup");
    await page.getByLabel("Email").fill(newEmail());
    await page.getByLabel("Password").fill("short");
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByLabel("Password")).toHaveAttribute("aria-invalid", "true");
    await expect(page.getByLabel("Password")).toBeFocused();

    await page.goto("/?auth=signin");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill("wrong-password-123");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByText("Email or password is incorrect.")).toHaveAttribute("role", "alert");
    await expect(page.getByLabel("Email")).toHaveValue(email);
  });

  test("ignores off-site next= destinations", async ({ page }) => {
    const email = await signUp(page);
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.goto("/?auth=signin&next=//evil.example/x");
    await fillAuth(page, email, "Sign in");
    await expect(page).toHaveURL(/127\.0\.0\.1:\d+\/scan$/);
  });

  test("protected pages and the API require a session", async ({ page, request }) => {
    for (const path of ["/scan", "/account", "/scans/doesnotexist"]) {
      await page.goto(path);
      await expect(page).toHaveURL(new RegExp(`/\\?auth=signin&next=${encodeURIComponent(path)}$`));
    }
    const list = await request.get("/api/scans");
    expect(list.status()).toBe(401);
    const create = await request.post("/api/scans", { data: { kind: "code", content: "x" } });
    expect(create.status()).toBe(401);
  });

  test("a scan is visible only to the account that ran it", async ({ browser }) => {
    const alice = await browser.newPage();
    await signUp(alice);
    await alice.getByRole("tab", { name: /Code snippet/ }).click();
    await alice.getByRole("button", { name: "Flask handler (Python)" }).click();
    await expect(alice.getByLabel("Source code")).toHaveValue(/pickle\.loads/);
    await alice.getByRole("button", { name: "Run scan" }).click();
    await alice.waitForURL(/\/scans\/[a-z0-9]+$/);
    const id = alice.url().split("/").pop()!;

    const bob = await browser.newPage();
    await signUp(bob);
    await expect(bob.getByText(/^No scans yet/)).toBeVisible();
    // The page streams, so notFound() arrives after the 200 status; what matters is that nothing leaks.
    await bob.goto(`/scans/${id}`);
    await expect(bob.getByRole("heading", { name: "Scan not found" })).toBeVisible();
    await expect(bob.locator("body")).not.toContainText("app.py");
    for (const path of [`/api/scans/${id}`, `/api/scans/${id}/export?format=json`, `/api/scans/${id}/export?format=md`]) {
      expect((await bob.request.get(path)).status(), path).toBe(404);
    }
    const patch = await bob.request.patch(`/api/scans/${id}/checklist`, { data: { itemId: "x", done: true } });
    expect([400, 404]).toContain(patch.status());
    expect((await bob.request.get("/api/scans")).ok()).toBe(true);
    expect(JSON.stringify(await (await bob.request.get("/api/scans")).json())).not.toContain(id);

    // Alice still sees it.
    expect((await alice.request.get(`/api/scans/${id}`)).status()).toBe(200);
    await alice.close();
    await bob.close();
  });
});

test.describe("scan flow", () => {
  test.beforeEach(async ({ page }) => {
    await signUp(page);
  });

  test("code snippet → results → drawer → copy patch → export", async ({ page }) => {
    await page.goto("/scan");
    await expect(page.getByRole("heading", { name: "Scan an AI application" })).toBeVisible();

    // Strict CSP is served with a per-request nonce and no unsafe-inline scripts.
    const res = await page.request.get("/");
    const csp = res.headers()["content-security-policy"];
    expect(csp).toMatch(/script-src 'self' 'nonce-[^']+' 'strict-dynamic'/);
    expect(csp).not.toMatch(/script-src[^;]*'unsafe-inline'/);

    await page.getByRole("tab", { name: /Code snippet/ }).click();
    await page.getByRole("button", { name: "Next.js route (TS)" }).click();
    await expect(page.getByLabel("Source code")).toHaveValue(/chat\.completions\.create/);
    await page.getByRole("button", { name: "Run scan" }).click();

    await page.waitForURL(/\/scans\/[a-z0-9]+$/);
    await expect(page.getByRole("heading", { name: "app/api/chat/route.ts" })).toBeVisible();
    await expect(page.getByRole("meter", { name: "Risk score" })).toBeVisible();
    // The most serious issues come first, with their fix steps on the page.
    const fixFirst = page.getByRole("region", { name: "Fix these first" });
    await expect(fixFirst.getByRole("heading", { name: "Model output reaches code or shell execution" })).toBeVisible();
    await expect(fixFirst.getByText("How to fix it").first()).toBeVisible();
    await expect(page.getByText("Critical", { exact: true }).first()).toBeVisible();

    // Raw secrets from the snippet must never be rendered.
    await expect(page.locator("body")).not.toContainText("Zq3xV9mK2pL7wR4tY8uN1bC6dF0gH5jA");
    await expect(page.locator("body")).toContainText("[REDACTED:openai_key]");

    // Filter to critical only, then open the exec finding.
    for (const s of ["High", "Medium", "Low", "Info"]) await page.getByRole("button", { name: s, exact: true, pressed: true }).click();
    const execFinding = page.getByRole("button", { name: "Model output reaches code or shell execution" });
    await expect(execFinding).toBeVisible();
    await execFinding.click();

    const drawer = page.getByRole("dialog", { name: "Model output reaches code or shell execution" });
    await expect(drawer).toBeVisible();
    await expect(drawer.getByText("How to fix")).toBeVisible();
    await drawer.getByRole("button", { name: "Copy patch" }).click();
    await expect(drawer.getByRole("button", { name: "Copied" })).toBeVisible();
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    expect(clip).toContain("z.discriminatedUnion");

    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();

    // Checklist toggles persist.
    const firstItem = page.getByRole("region", { name: "Remediation checklist" }).getByRole("checkbox").first();
    const saved = page.waitForResponse((r) => r.url().includes("/checklist") && r.request().method() === "PATCH");
    await firstItem.check();
    expect((await saved).status()).toBe(200);
    await page.reload();
    await expect(page.getByRole("region", { name: "Remediation checklist" }).getByRole("checkbox").first()).toBeChecked();

    // Exports.
    const id = page.url().split("/").pop();
    const md = await page.request.get(`/api/scans/${id}/export?format=md`);
    expect(md.headers()["content-type"]).toContain("text/markdown");
    expect(await md.text()).toContain("# ScanAI report");
    const json = await (await page.request.get(`/api/scans/${id}/export?format=json`)).json();
    expect(json.schema).toBe("scanai/report@1");
    expect(JSON.stringify(json)).not.toContain("Zq3xV9mK2pL7wR4tY8uN1bC6dF0gH5jA");

    // Scan appears in the recent list.
    await page.goto("/scan");
    await expect(page.getByRole("link", { name: "app/api/chat/route.ts" }).first()).toBeVisible();
  });

  test("manifest scan via example", async ({ page }) => {
    await page.goto("/scan");
    await page.getByRole("tab", { name: /Config \/ manifest/ }).click();
    await page.getByRole("button", { name: "MCP config" }).click();
    await page.getByRole("button", { name: "Run scan" }).click();
    await page.waitForURL(/\/scans\//);
    await expect(page.getByRole("button", { name: "Instruction-like content in a tool description" })).toBeVisible();
  });

  test("target tabs follow the WAI-ARIA keyboard pattern", async ({ page }) => {
    await page.goto("/scan");
    const website = page.getByRole("tab", { name: /Website/ });
    const code = page.getByRole("tab", { name: /Code snippet/ });
    const manifest = page.getByRole("tab", { name: /Config \/ manifest/ });

    // Only the selected tab is in the tab order.
    await expect(website).toHaveAttribute("tabindex", "0");
    await expect(code).toHaveAttribute("tabindex", "-1");

    await website.focus();
    await page.keyboard.press("ArrowRight");
    await expect(code).toBeFocused();
    await expect(code).toHaveAttribute("aria-selected", "true");
    await expect(page.getByLabel("Source code")).toBeVisible();

    await page.keyboard.press("End");
    await expect(manifest).toBeFocused();
    await page.keyboard.press("ArrowRight"); // wraps
    await expect(website).toBeFocused();
    await expect(website).toHaveAttribute("aria-selected", "true");
  });

  test("API refuses SSRF targets and non-JSON bodies", async ({ page }) => {
    const request = page.request; // shares the signed-in session cookie
    const metadata = await request.post("/api/scans", { data: { kind: "url", url: "http://169.254.169.254/latest/meta-data/" } });
    expect(metadata.status()).toBe(400);
    expect((await metadata.json()).error.message).toMatch(/private or reserved/);

    const local = await request.post("/api/scans", { data: { kind: "url", url: "http://localhost:3000/" } });
    expect(local.status()).toBe(400);

    const form = await request.post("/api/scans", { headers: { "content-type": "text/plain" }, data: '{"kind":"code","content":"x"}' });
    expect(form.status()).toBe(415);
  });

  test("rules page renders", async ({ page }) => {
    await page.goto("/rules");
    await expect(page.getByRole("heading", { name: "Rule catalog" })).toBeVisible();
    await expect(page.getByRole("cell", { name: /Prompt Injection/ }).first()).toBeVisible();
  });
});
