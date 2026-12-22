"use client";

import { useRef, useState, type ReactNode } from "react";
import { gsap, MOTION_QUERIES, ScrollTrigger, useGSAP } from "@/components/motion/gsap";
import { Quiet3D, RuleTowers } from "@/components/three/lazy";
import { SEVERITY_STYLE } from "@/components/ui";
import type { Severity } from "@/lib/scanner/types";

export type LedgerRow = {
  code: string;
  name: string;
  rules: Array<{ id: string; severity: Severity }>;
};

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const pluralRules = (n: number) => `${n} ${n === 1 ? "rule" : "rules"}`;

/**
 * The OWASP coverage ledger with its 3D model. Reading down the list (by
 * scroll or pointer) picks out that risk's column in the model.
 */
export function CoverageLedger({ intro, rows }: { intro: ReactNode; rows: LedgerRow[] }) {
  const root = useRef<HTMLDivElement>(null);
  const rotation = useRef(0);
  const [active, setActive] = useState<number | null>(null);
  const columns = rows.map((r) => ({ code: r.code, severities: r.rules.map((x) => x.severity) }));
  const current = active === null ? null : rows[active];

  useGSAP(
    () => {
      const el = root.current;
      if (!el) return;
      const q = gsap.utils.selector(el);
      const rowEls = q("[data-ledger-row]");

      // Which row is being read: the one crossing the middle of the screen.
      rowEls.forEach((row, i) => {
        ScrollTrigger.create({
          trigger: row,
          start: "top 58%",
          end: "bottom 58%",
          onToggle: (self) => {
            if (self.isActive) setActive(i);
          },
        });
      });
      ScrollTrigger.create({
        trigger: q("ol")[0],
        start: "top 58%",
        end: "bottom 58%",
        onLeave: () => setActive(null),
        onLeaveBack: () => setActive(null),
      });
      ScrollTrigger.create({
        trigger: el,
        start: "top bottom",
        end: "bottom top",
        onUpdate: (self) => {
          rotation.current = self.progress;
        },
      });

      const mm = gsap.matchMedia();
      mm.add(MOTION_QUERIES, (ctx) => {
        if (!ctx.conditions?.motion) return;
        gsap.set(rowEls, { opacity: 0 });
        ScrollTrigger.batch(rowEls, {
          start: "top 90%",
          once: true,
          onEnter: (batch) => {
            gsap.fromTo(batch, { opacity: 0, x: 24 }, { opacity: 1, x: 0, duration: 0.7, stagger: 0.06, ease: "power3.out" });
            gsap.fromTo(
              batch.flatMap((r) => gsap.utils.toArray<HTMLElement>("[data-bar]", r)),
              { scaleY: 0 },
              { scaleY: 1, transformOrigin: "50% 100%", duration: 0.5, stagger: 0.025, delay: 0.2, ease: "back.out(2.5)" },
            );
          },
        });
      });
      return () => mm.revert();
    },
    { scope: root },
  );

  return (
    <div ref={root} className="grid grid-cols-1 gap-x-16 gap-y-8 lg:grid-cols-[minmax(0,420px)_minmax(0,1fr)]">
      <div>
        {intro}
        <div className="mt-8 lg:sticky lg:top-20">
          <div className="relative aspect-[4/3] w-full">
            <Quiet3D>
              <RuleTowers columns={columns} active={active} rotation={rotation} />
            </Quiet3D>
          </div>
          <p aria-hidden="true" className="mt-2 min-h-[2.5rem] text-sm leading-snug text-ink-2">
            {current ? (
              <>
                <span className="font-mono text-muted">{current.code}</span> {current.name}:{" "}
                {current.rules.length > 0 ? pluralRules(current.rules.length) : "no fixed rule, needs human review"}
              </>
            ) : (
              <span className="text-muted">Each column is one risk; each block is one rule.</span>
            )}
          </p>
        </div>
      </div>

      <ol className="self-start border-t border-ink">
        {rows.map((c, i) => {
          const counts = SEVERITY_ORDER.map((s) => [s, c.rules.filter((r) => r.severity === s).length] as const).filter(([, n]) => n > 0);
          const isActive = active === i;
          return (
            <li
              key={c.code}
              data-ledger-row
              onPointerEnter={() => setActive(i)}
              className={`relative grid grid-cols-[3.5rem_minmax(0,1fr)] items-center gap-x-4 gap-y-2 border-b border-rule py-3.5 transition-colors duration-300 sm:grid-cols-[3.5rem_minmax(0,1fr)_auto] ${isActive ? "bg-panel" : ""}`}
            >
              <span
                aria-hidden="true"
                className={`absolute inset-y-0 -left-3 w-[3px] bg-ink transition-transform duration-300 origin-top ${isActive ? "scale-y-100" : "scale-y-0"}`}
              />
              <span className="font-mono text-[13px] font-medium text-muted">{c.code}</span>
              <span className="text-[15px] font-medium">{c.name}</span>
              <span className="col-start-2 flex items-center gap-3 sm:col-start-3 sm:justify-end">
                {c.rules.length > 0 ? (
                  <>
                    <span aria-hidden="true" className="flex items-end gap-[3px]">
                      {c.rules.map((r) => (
                        <span key={r.id} data-bar className={`h-3.5 w-2 ${SEVERITY_STYLE[r.severity].bar}`} />
                      ))}
                    </span>
                    <span className="w-14 shrink-0 text-right text-sm text-ink-2 tabular-nums">{pluralRules(c.rules.length)}</span>
                    <span className="sr-only">: {counts.map(([s, n]) => `${n} ${SEVERITY_STYLE[s].label.toLowerCase()}`).join(", ")}</span>
                  </>
                ) : (
                  <span className="text-sm text-muted">Needs human review</span>
                )}
              </span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
