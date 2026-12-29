import { createHash, timingSafeEqual } from "node:crypto";
import { purgeExpiredScans } from "@/lib/scans/retention";

/**
 * Daily deletion of expired scan reports, called by Vercel Cron (vercel.json).
 * Vercel sends `Authorization: Bearer $CRON_SECRET`; without CRON_SECRET set
 * the route refuses every call.
 */
export async function GET(req: Request) {
  const secret = process.env.CRON_SECRET;
  const presented = req.headers.get("authorization") ?? "";
  const digest = (v: string) => createHash("sha256").update(v).digest();
  if (!secret || !timingSafeEqual(digest(presented), digest(`Bearer ${secret}`))) {
    return Response.json({ error: { code: "unauthorized", message: "Not allowed" } }, { status: 401 });
  }
  const purged = await purgeExpiredScans();
  return Response.json({ ok: true, ...purged });
}
