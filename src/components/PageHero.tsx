import type { ReactNode } from "react";

/** Paints a band's background edge to edge while its content stays in the page column (same trick as the home page). */
export const BLEED = "shadow-[0_0_0_100vmax_var(--bleed)] [clip-path:inset(0_-100vmax)]";

/**
 * The ink band that opens every app page, continuing the header the way the
 * home page's hero does: same ink, the same blue glow and a faint grid.
 * `overlap` leaves room for the first panel below to rise into the band.
 */
export function PageHero({
  title,
  lead,
  back,
  actions,
  children,
  overlap = false,
  titleClassName = "",
}: {
  title: ReactNode;
  lead?: ReactNode;
  /** A small link above the title, e.g. back to the list. */
  back?: ReactNode;
  actions?: ReactNode;
  /** Extra content inside the band, under the title (stats, tabs). */
  children?: ReactNode;
  overlap?: boolean;
  titleClassName?: string;
}) {
  return (
    <section
      className={`relative isolate -mt-8 bg-ink pt-10 text-white [--bleed:var(--color-ink)] sm:pt-12 ${overlap ? "pb-24" : "pb-10 sm:pb-12"} ${BLEED}`}
    >
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-y-0 inset-x-[calc(50%-50vw)] -z-10 bg-[radial-gradient(ellipse_at_82%_0%,rgb(10_88_168/0.4),transparent_55%),linear-gradient(rgb(255_255_255/0.035)_1px,transparent_1px),linear-gradient(90deg,rgb(255_255_255/0.035)_1px,transparent_1px)] bg-size-[auto,40px_40px,40px_40px] mask-[linear-gradient(to_bottom,black_30%,transparent)]"
      />
      <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-5">
        <div className="min-w-0 max-w-3xl">
          {back && <div className="mb-3 text-sm text-white/60">{back}</div>}
          <h1 className={`text-[clamp(2rem,4vw,3rem)] leading-[1.02] font-semibold tracking-[-0.03em] text-balance ${titleClassName}`}>{title}</h1>
          {lead && <div className="mt-4 max-w-[62ch] text-[16px] leading-relaxed text-white/70">{lead}</div>}
        </div>
        {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
      </div>
      {children && <div className="mt-8">{children}</div>}
    </section>
  );
}

/** A figure in the ink band: big number, label, optional note. */
export function HeroStat({ label, value, note, tone }: { label: string; value: ReactNode; note?: ReactNode; tone?: string }) {
  return (
    <div className="min-w-0 border-l border-white/15 pl-4">
      <dt className="text-[13px] text-white/60">{label}</dt>
      <dd className={`mt-1 font-mono text-[30px] leading-none font-semibold tabular-nums ${tone ?? "text-white"}`}>{value}</dd>
      {note && <dd className="mt-1.5 text-[13px] text-white/55">{note}</dd>}
    </div>
  );
}
