"use client";

import { useRef, type ReactNode } from "react";
import { gsap, MOTION_QUERIES, ScrollTrigger, SplitText, useGSAP } from "./gsap";

/**
 * Page-wide motion for the home page, driven by data attributes so the page
 * itself stays a Server Component:
 *
 *   data-intro          hidden by CSS until this runs (see globals.css), then revealed
 *   data-split          heading split into words that rise out of a line mask
 *   data-intro-item     hero copy that fades up after the heading
 *   data-hero / data-hero-copy / data-hero-tilt / data-hero-depth
 *                       pointer tilt and scroll depth for the hero
 *   data-reveal         fades up when scrolled into view
 *   data-cards / data-card
 *                       cards that fold up into place, then tilt under the pointer
 *   data-track / data-track-line / data-track-dot / data-track-step
 *                       the "how to use" track draws itself as you scroll
 *
 * Reveals animate opacity only, never visibility, so content that has not
 * scrolled into view yet stays in the accessibility tree.
 *
 * Everything sits inside gsap.matchMedia, so reduced motion gets the finished
 * page with no movement, and useGSAP reverts it all on unmount.
 */
export function HomeMotion({ children }: { children: ReactNode }) {
  const root = useRef<HTMLDivElement>(null);

  useGSAP(
    (_, contextSafe) => {
      const el = root.current;
      if (!el || !contextSafe) return;
      const q = gsap.utils.selector(el);
      const mm = gsap.matchMedia();

      mm.add(MOTION_QUERIES, (ctx) => {
        const { motion, finePointer } = ctx.conditions as Record<keyof typeof MOTION_QUERIES, boolean>;
        if (!motion) return;
        const cleanups: Array<() => void> = [];

        // ---- Hero intro -------------------------------------------------
        gsap.set(q("[data-intro]"), { opacity: 1 });
        const intro = gsap.timeline({ defaults: { ease: "power3.out" } });
        q("[data-split]").forEach((heading) => {
          if (!heading.closest("[data-hero]")) return;
          SplitText.create(heading, {
            type: "words,lines",
            mask: "lines",
            autoSplit: true,
            onSplit: (self) =>
              intro.from(self.words, { yPercent: 110, duration: 0.95, stagger: 0.028 }, 0),
          });
        });
        intro.from(q("[data-intro-item]"), { opacity: 0, y: 18, duration: 0.8, stagger: 0.08 }, 0.35);

        // Hero depth on scroll: the copy drifts up and dims; the demo stays put a little longer.
        const hero = q("[data-hero]")[0] as HTMLElement | undefined;
        if (hero) {
          gsap
            .timeline({ scrollTrigger: { trigger: hero, start: "top top", end: "bottom top", scrub: 0.6 } })
            .to(q("[data-hero-copy]"), { yPercent: -18, opacity: 0.15, ease: "none" }, 0)
            .to(q("[data-hero-depth]"), { y: -70, ease: "none" }, 0);
        }

        // Pointer tilt on the demo panel.
        const tilt = q("[data-hero-tilt]")[0];
        if (hero && tilt && finePointer) {
          gsap.set(tilt, { transformPerspective: 1400, transformOrigin: "50% 50%" });
          const rx = gsap.quickTo(tilt, "rotationX", { duration: 0.8, ease: "power3.out" });
          const ry = gsap.quickTo(tilt, "rotationY", { duration: 0.8, ease: "power3.out" });
          const onMove = contextSafe((e: PointerEvent) => {
            const r = hero.getBoundingClientRect();
            const nx = (e.clientX - r.left) / r.width - 0.5;
            const ny = (e.clientY - r.top) / r.height - 0.5;
            ry(nx * 9);
            rx(-ny * 7);
          });
          const onLeave = contextSafe(() => {
            rx(0);
            ry(0);
          });
          hero.addEventListener("pointermove", onMove);
          hero.addEventListener("pointerleave", onLeave);
          cleanups.push(() => {
            hero.removeEventListener("pointermove", onMove);
            hero.removeEventListener("pointerleave", onLeave);
          });
        }

        // ---- Scroll reveals --------------------------------------------
        q("[data-split]").forEach((heading) => {
          if (heading.closest("[data-hero]")) return;
          SplitText.create(heading, {
            type: "words,lines",
            mask: "lines",
            autoSplit: true,
            onSplit: (self) =>
              gsap.from(self.words, {
                yPercent: 110,
                duration: 0.9,
                stagger: 0.03,
                ease: "power3.out",
                scrollTrigger: { trigger: heading, start: "top 85%", once: true },
              }),
          });
        });

        const reveals = q("[data-reveal]");
        if (reveals.length) {
          gsap.set(reveals, { opacity: 0, y: 28 });
          ScrollTrigger.batch(reveals, {
            start: "top 88%",
            once: true,
            onEnter: (batch) =>
              gsap.to(batch, { opacity: 1, y: 0, duration: 0.9, stagger: 0.09, ease: "power3.out", overwrite: true }),
          });
        }

        // ---- Cards: fold up, then tilt -----------------------------------
        q("[data-cards]").forEach((group) => {
          const cards = gsap.utils.toArray<HTMLElement>("[data-card]", group);
          gsap.from(cards, {
            opacity: 0,
            y: 60,
            rotationX: -14,
            transformPerspective: 1000,
            transformOrigin: "50% 0%",
            duration: 1,
            stagger: 0.12,
            ease: "power3.out",
            scrollTrigger: { trigger: group, start: "top 80%", once: true },
          });
          if (!finePointer) return;
          cards.forEach((card) => {
            const rx = gsap.quickTo(card, "rotationX", { duration: 0.6, ease: "power3.out" });
            const ry = gsap.quickTo(card, "rotationY", { duration: 0.6, ease: "power3.out" });
            const lift = gsap.quickTo(card, "y", { duration: 0.6, ease: "power3.out" });
            const onMove = contextSafe((e: PointerEvent) => {
              const r = card.getBoundingClientRect();
              ry(((e.clientX - r.left) / r.width - 0.5) * 8);
              rx(-((e.clientY - r.top) / r.height - 0.5) * 8);
              lift(-6);
            });
            const onLeave = contextSafe(() => {
              rx(0);
              ry(0);
              lift(0);
            });
            card.addEventListener("pointermove", onMove);
            card.addEventListener("pointerleave", onLeave);
            cleanups.push(() => {
              card.removeEventListener("pointermove", onMove);
              card.removeEventListener("pointerleave", onLeave);
            });
          });
        });

        // ---- How-to track ------------------------------------------------
        q("[data-track]").forEach((track) => {
          const line = track.querySelector("[data-track-line]");
          const dots = gsap.utils.toArray<HTMLElement>("[data-track-dot]", track);
          const steps = gsap.utils.toArray<HTMLElement>("[data-track-step]", track);
          const tl = gsap.timeline({
            scrollTrigger: { trigger: track, start: "top 82%", end: "bottom 55%", scrub: 0.8 },
          });
          if (line) tl.fromTo(line, { scaleX: 0 }, { scaleX: 1, ease: "none", duration: 1 }, 0);
          steps.forEach((step, i) => {
            const at = i / Math.max(1, steps.length);
            tl.from(step, { opacity: 0, y: 24, duration: 0.25, ease: "power2.out" }, at);
            if (dots[i]) tl.from(dots[i], { scale: 0, duration: 0.12, ease: "back.out(3)" }, at);
          });
        });

        return () => cleanups.forEach((fn) => fn());
      });

      return () => mm.revert();
    },
    { scope: root },
  );

  return <div ref={root}>{children}</div>;
}
