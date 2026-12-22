"use client";

import { useGSAP } from "@gsap/react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { SplitText } from "gsap/SplitText";

// Registered once for every client component that animates.
gsap.registerPlugin(useGSAP, ScrollTrigger, SplitText);

/** matchMedia conditions shared by the home page's animations. */
export const MOTION_QUERIES = {
  motion: "(prefers-reduced-motion: no-preference)",
  finePointer: "(hover: hover) and (pointer: fine)",
  wide: "(min-width: 1024px)",
};

export { gsap, ScrollTrigger, SplitText, useGSAP };
