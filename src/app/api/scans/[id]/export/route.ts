import { handleError, jsonError, requireCaller } from "@/lib/api/http";
import { toJsonReport, toMarkdownReport } from "@/lib/export";
import { getScan } from "@/lib/scans/repository";

export async function GET(req: Request, ctx: RouteContext<"/api/scans/[id]/export">) {
  try {
    const { user } = await requireCaller(req);
    const { id } = await ctx.params;
    const format = new URL(req.url).searchParams.get("format") ?? "json";
    if (format !== "json" && format !== "md") return jsonError(400, "invalid_format", "format must be json or md");
    const scan = await getScan(id, user.id);
    if (!scan) return jsonError(404, "not_found", "Scan not found");

    const base = `scanai-${scan.id}`;
    if (format === "md") {
      return new Response(toMarkdownReport(scan), {
        headers: { "content-type": "text/markdown; charset=utf-8", "content-disposition": `attachment; filename="${base}.md"` },
      });
    }
    return new Response(JSON.stringify(toJsonReport(scan), null, 2), {
      headers: { "content-type": "application/json; charset=utf-8", "content-disposition": `attachment; filename="${base}.json"` },
    });
  } catch (err) {
    return handleError(err);
  }
}
