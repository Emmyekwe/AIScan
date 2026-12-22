import { handleError, jsonError, requireCaller } from "@/lib/api/http";
import { getScan } from "@/lib/scans/repository";

export async function GET(req: Request, ctx: RouteContext<"/api/scans/[id]">) {
  try {
    const { user } = await requireCaller(req);
    const { id } = await ctx.params;
    const scan = await getScan(id, user.id);
    // Someone else's scan and a missing scan get the same answer.
    if (!scan) return jsonError(404, "not_found", "Scan not found");
    return Response.json({ scan });
  } catch (err) {
    return handleError(err);
  }
}
