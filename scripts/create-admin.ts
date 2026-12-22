/**
 * Create an admin account, or promote an existing one.
 *
 *   npm run admin:create -- admin@example.com
 *
 * The password comes from the ADMIN_PASSWORD environment variable, never from
 * the command line (arguments end up in shell history and process lists). If
 * it is not set, a random password is generated and printed once.
 *
 * For an existing account the password is only changed when ADMIN_PASSWORD is
 * set or --reset-password is passed.
 */
import { randomBytes } from "node:crypto";
import { PrismaClient } from "@prisma/client";
import { PASSWORD_MAX, PASSWORD_MIN } from "../src/lib/auth/limits";
import { hashPassword } from "../src/lib/auth/password";
import { SignUpSchema } from "../src/lib/auth/schemas";

const prisma = new PrismaClient();

async function main() {
  const args = process.argv.slice(2);
  const email = args.find((a) => !a.startsWith("--"));
  const reset = args.includes("--reset-password");
  if (!email) throw new Error("Usage: npm run admin:create -- <email> [--reset-password]");

  const given = process.env.ADMIN_PASSWORD;
  if (given && (given.length < PASSWORD_MIN || given.length > PASSWORD_MAX)) {
    throw new Error(`ADMIN_PASSWORD must be ${PASSWORD_MIN} to ${PASSWORD_MAX} characters.`);
  }
  const password = given ?? randomBytes(18).toString("base64url"); // 24 characters, 144 bits
  // Same normalisation and checks as the sign-up form.
  const parsed = SignUpSchema.parse({ email, password });

  const existing = await prisma.user.findUnique({ where: { email: parsed.email }, select: { id: true, role: true } });
  const setPassword = !existing || reset || !!given;
  const passwordHash = setPassword ? await hashPassword(parsed.password) : undefined;

  const user = await prisma.$transaction(async (tx) => {
    const u = existing
      ? await tx.user.update({ where: { id: existing.id }, data: { role: "admin", disabledAt: null, ...(passwordHash ? { passwordHash } : {}) } })
      : await tx.user.create({ data: { email: parsed.email, role: "admin", passwordHash: passwordHash! } });
    // A changed password ends every existing session.
    if (existing && passwordHash) await tx.session.deleteMany({ where: { userId: u.id } });
    await tx.auditLog.create({
      data: {
        actorEmail: "command line (admin:create)",
        action: existing ? "user.role" : "user.create",
        targetType: "user",
        targetId: u.id,
        targetLabel: u.email,
        detail: existing ? `${existing.role} → admin${passwordHash ? ", password reset" : ""}` : "role=admin",
      },
    });
    return u;
  });

  console.log(existing ? `Promoted ${user.email} to admin.` : `Created admin ${user.email}.`);
  if (setPassword && !given) {
    console.log(`Password: ${password}`);
    console.log("Shown once. Sign in, then change it under Account.");
  } else if (!setPassword) {
    console.log("Password unchanged.");
  }
}

main()
  .catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
