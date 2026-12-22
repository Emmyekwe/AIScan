import { PrismaClient } from "@prisma/client";

/** Deletes every account the suite created; their sessions and scans cascade. */
export default async function teardown() {
  const prisma = new PrismaClient();
  try {
    const where = { email: { startsWith: "e2e+", endsWith: "@scanai.test" } };
    await prisma.auditLog.deleteMany({ where: { OR: [{ actorEmail: where.email }, { targetLabel: where.email }] } });
    const { count } = await prisma.user.deleteMany({ where });
    console.log(`teardown: removed ${count} e2e accounts`);
  } finally {
    await prisma.$disconnect();
  }
}
