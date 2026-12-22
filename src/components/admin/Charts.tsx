/**
 * Small server-rendered charts for the admin dashboard. Plain HTML, no chart
 * library: hover (or the table view) gives exact values, colour never carries
 * meaning alone (legend + labels), and marks stay thin and rounded at the data end.
 *
 * Series colours were checked with the dataviz palette validator against the
 * white panel: #0a58a8 (completed / sign-ups) and #c4321f (failed) pass every
 * check, including colour-blind separation.
 */

export const SERIES = {
  completed: { name: "Completed", color: "#0a58a8" },
  failed: { name: "Failed", color: "#c4321f" },
  signups: { name: "New accounts", color: "#0a58a8" },
} as const;

type Series = { name: string; color: string };

export interface Column {
  /** Short axis label, e.g. "12 Dec". */
  label: string;
  /** Long label for the tooltip and table, e.g. "Fri 12 Dec". */
  full: string;
  values: number[];
}

/** Rounds the axis maximum up to 1, 2 or 5 × a power of ten, so gridlines land on readable numbers. */
function niceMax(n: number) {
  if (n <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(n));
  return ([1, 2, 5, 10].find((m) => m * p >= n) ?? 10) * p;
}

export function ColumnChart({
  title,
  description,
  columns,
  series,
  height = 168,
}: {
  title: string;
  description: string;
  columns: Column[];
  series: Series[];
  height?: number;
}) {
  const totals = columns.map((c) => c.values.reduce((a, b) => a + b, 0));
  const max = niceMax(Math.max(0, ...totals));
  const ticks = [max, max / 2, 0];
  const labelEvery = Math.ceil(columns.length / 6);
  const sum = totals.reduce((a, b) => a + b, 0);

  return (
    <figure className="min-w-0">
      <figcaption className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <span className="text-[15px] font-semibold tracking-tight">{title}</span>
        {series.length > 1 && (
          <span className="flex gap-3 text-xs text-ink-2" aria-hidden="true">
            {series.map((s) => (
              <span key={s.name} className="flex items-center gap-1.5">
                <span className="size-2.5 rounded-[2px]" style={{ background: s.color }} />
                {s.name}
              </span>
            ))}
          </span>
        )}
      </figcaption>
      <p className="mt-0.5 text-[13px] text-muted">{description}</p>

      <div aria-hidden="true" className="mt-4 grid grid-cols-[auto_minmax(0,1fr)] gap-x-2">
        {/* y axis */}
        <div className="relative w-6 text-right font-mono text-[10px] text-muted tabular-nums" style={{ height }}>
          {ticks.map((t, i) => (
            <span key={t} className="absolute right-0 -translate-y-1/2" style={{ top: `${(i / (ticks.length - 1)) * 100}%` }}>
              {t}
            </span>
          ))}
        </div>
        <div className="relative" style={{ height }}>
          {ticks.map((t, i) => (
            <span
              key={t}
              className={`absolute inset-x-0 h-px ${t === 0 ? "bg-rule-strong" : "bg-rule/70"}`}
              style={{ top: `${(i / (ticks.length - 1)) * 100}%` }}
            />
          ))}
          <div className="absolute inset-0 flex items-end gap-[2px]">
            {columns.map((c, i) => (
              <div key={c.full} className="group relative flex h-full min-w-0 flex-1 flex-col justify-end">
                {/* full-height hit target; the hovered column gets a faint band */}
                <span className="absolute inset-0 rounded-[3px] group-hover:bg-sunken/70" />
                <div className="relative flex flex-col-reverse gap-[2px]">
                  {c.values.map((v, si) =>
                    v > 0 ? (
                      <span
                        key={si}
                        className="block w-full first:rounded-b-none last:rounded-t-[3px]"
                        style={{ height: `${(v / max) * height}px`, background: series[si]?.color }}
                      />
                    ) : null,
                  )}
                </div>
                <span
                  className={`pointer-events-none absolute bottom-full z-10 mb-2 hidden w-max rounded-md border border-rule bg-panel px-2.5 py-1.5 text-xs shadow-[0_10px_30px_-12px_rgb(16_18_20/0.4)] group-hover:block ${
                    i < columns.length / 2 ? "left-0" : "right-0"
                  }`}
                >
                  <span className="block font-medium">{c.full}</span>
                  {series.map((s, si) => (
                    <span key={s.name} className="flex items-center gap-1.5 text-ink-2">
                      <span className="size-2 rounded-[2px]" style={{ background: s.color }} />
                      {s.name}: <span className="font-mono text-ink tabular-nums">{c.values[si] ?? 0}</span>
                    </span>
                  ))}
                </span>
              </div>
            ))}
          </div>
        </div>
        <span />
        <div className="mt-1.5 flex gap-[2px] font-mono text-[10px] text-muted">
          {columns.map((c, i) => (
            <span key={c.full} className="min-w-0 flex-1 overflow-visible whitespace-nowrap">
              {i % labelEvery === 0 ? c.label : ""}
            </span>
          ))}
        </div>
      </div>

      <details className="mt-3 text-sm">
        <summary className="cursor-pointer text-[13px] text-accent underline-offset-2 hover:underline">Show as table ({sum} in total)</summary>
        <div className="mt-2 max-h-64 overflow-y-auto border border-rule">
          <table className="w-full text-[13px]">
            <caption className="sr-only">{title}</caption>
            <thead>
              <tr className="border-b border-rule bg-paper text-left">
                <th scope="col" className="px-3 py-1.5 font-medium">
                  Day
                </th>
                {series.map((s) => (
                  <th key={s.name} scope="col" className="px-3 py-1.5 text-right font-medium">
                    {s.name}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {columns.map((c) => (
                <tr key={c.full} className="border-b border-rule last:border-0">
                  <th scope="row" className="px-3 py-1 text-left font-normal">
                    {c.full}
                  </th>
                  {series.map((s, si) => (
                    <td key={s.name} className="px-3 py-1 text-right font-mono tabular-nums">
                      {c.values[si] ?? 0}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}

/** Horizontal bars: label, bar, value. The label names each bar, so colour is never the only cue. */
export function BarList({
  title,
  description,
  rows,
  empty = "Nothing recorded yet.",
  stacked = false,
}: {
  title: string;
  description?: string;
  rows: Array<{ key: string; label: React.ReactNode; value: number; color?: string; href?: string; note?: string }>;
  empty?: string;
  /** Put each label on its own line above its bar, for long labels such as rule titles. */
  stacked?: boolean;
}) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  const total = rows.reduce((a, r) => a + r.value, 0);
  return (
    <figure className="min-w-0">
      <figcaption className="text-[15px] font-semibold tracking-tight">{title}</figcaption>
      {description && <p className="mt-0.5 text-[13px] text-muted">{description}</p>}
      {total === 0 ? (
        <p className="mt-4 text-sm text-muted">{empty}</p>
      ) : (
        <ul className="mt-4 space-y-2.5">
          {rows.map((r) => (
            <li
              key={r.key}
              className={`grid items-center gap-x-3 text-sm ${stacked ? "grid-cols-[minmax(0,1fr)_3.5rem] gap-y-1.5" : "grid-cols-[minmax(0,9rem)_minmax(0,1fr)_3.5rem]"}`}
              title={r.note}
            >
              <span className={stacked ? "col-span-2 leading-snug text-ink-2" : "truncate text-ink-2"}>{r.label}</span>
              <span className="h-2.5 rounded-r-[3px] bg-sunken" aria-hidden="true">
                <span
                  className="block h-full rounded-r-[3px]"
                  style={{ width: `${Math.max(r.value > 0 ? 2 : 0, (r.value / max) * 100)}%`, background: r.color ?? "#0a58a8" }}
                />
              </span>
              <span className="text-right font-mono text-[13px] tabular-nums">
                {r.value.toLocaleString("en-GB")}
                <span className="sr-only"> of {total}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </figure>
  );
}
