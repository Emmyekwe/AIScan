/**
 * Create a normal (non-admin) account.
 *
 *   npm run user:create -- someone@example.com
 *
 * The password comes from the USER_PASSWORD environment variable, never from
 * the command line (arguments end up in shell history and process lists). If
 * it is not set, a random password is generated and printed once.
 * Refuses to touch an account that already exists.
 */
import { randomBytes } from "node:crypto";
import { PrismaClient } from "@prisma/client";
import { PASSWORD_MAX, PASSWORD_MIN } from "../src/lib/auth/limits";
import { hashPassword } from "../src/lib/auth/password";
import { SignUpSchema } from "../src/lib/auth/schemas";

const prisma = new PrismaClient();

async function main() {
  const email = process.argv.slice(2).find((a) => !a.startsWith("--"));
  if (!email) throw new Error("Usage: npm run user:create -- <email>");

  const given = process.env.USER_PASSWORD;
  if (given && (given.length < PASSWORD_MIN || given.length > PASSWORD_MAX)) {
    throw new Error(`USER_PASSWORD must be ${PASSWORD_MIN} to ${PASSWORD_MAX} characters.`);
  }
  const password = given ?? randomBytes(12).toString("base64url"); // 16 characters, 96 bits
  // Same normalisation and checks as the sign-up form.
  const parsed = SignUpSchema.parse({ email, password });

  if (await prisma.user.findUnique({ where: { email: parsed.email }, select: { id: true } })) {
    throw new Error(`${parsed.email} already has an account. An admin can reset its password under Admin → Users.`);
  }
  const user = await prisma.$transaction(async (tx) => {
    const u = await tx.user.create({ data: { email: parsed.email, role: "user", passwordHash: await hashPassword(parsed.password) } });
    await tx.auditLog.create({
      data: { actorEmail: "command line (user:create)", action: "user.create", targetType: "user", targetId: u.id, targetLabel: u.email, detail: "role=user" },
    });
    return u;
  });

  console.log(`Created user ${user.email}.`);
  if (!given) {
    console.log(`Password: ${password}`);
    console.log("Shown once. Sign in, then change it under Account.");
  }
}

main()
  .catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
