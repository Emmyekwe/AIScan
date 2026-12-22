"use client";

import { useRef, type ReactNode } from "react";
import { HeroField, Quiet3D } from "@/components/three/lazy";

/** The hero section, with the 3D scan field laid behind its content. */
export function HeroStage({ children, className, labelledBy }: { children: ReactNode; className: string; labelledBy: string }) {
  const host = useRef<HTMLElement>(null);
  return (
    <section ref={host} aria-labelledby={labelledBy} data-hero className={className}>
      <div aria-hidden="true" className="pointer-events-none absolute inset-y-0 inset-x-[calc(50%-50vw)] -z-10 overflow-hidden">
        <Quiet3D>
          <HeroField host={host} />
        </Quiet3D>
      </div>
      {children}
    </section>
  );
}
