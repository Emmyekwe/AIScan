import { handleError, jsonError, readJson, requireCaller } from "@/lib/api/http";
import { setChecklistItem } from "@/lib/scans/repository";
import { ChecklistPatch } from "@/lib/scans/schemas";

export async function PATCH(req: Request, ctx: RouteContext<"/api/scans/[id]/checklist">) {
  try {
    const { user } = await requireCaller(req);
    const { id } = await ctx.params;
    const body = ChecklistPatch.parse(await readJson(req));
    const ok = await setChecklistItem(id, user.id, body.itemId, body.done);
    return ok ? Response.json({ ok: true }) : jsonError(404, "not_found", "Checklist item not found");
  } catch (err) {
    return handleError(err);
  }
}
