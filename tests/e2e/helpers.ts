import type { Page } from "@playwright/test";

export const PASSWORD = "e2e-password-123";
let seq = 0;
/** Unique per run; tests/e2e users all live under @scanai.test so they are easy to delete. */
export const newEmail = () => `e2e+${Date.now().toString(36)}-${process.pid}-${seq++}@scanai.test`;

export async function fillAuth(page: Page, email: string, submit: "Create account" | "Sign in") {
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: submit }).click();
}

/** Creates a fresh account through the UI and returns its email; leaves the page on /scan. */
export async function signUp(page: Page): Promise<string> {
  const email = newEmail();
  await page.goto("/?auth=signup");
  await fillAuth(page, email, "Create account");
  await page.waitForURL(/\/scan$/);
  return email;
}


/** Signs up through the UI, then promotes the account directly in the database. */
export async function signUpAdmin(page: Page): Promise<string> {
  const { PrismaClient } = await import("@prisma/client");
  const email = await signUp(page);
  const prisma = new PrismaClient();
  try {
    await prisma.user.update({ where: { email }, data: { role: "admin" } });
  } finally {
    await prisma.$disconnect();
  }
  return email;
}
