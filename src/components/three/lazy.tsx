"use client";

import dynamic from "next/dynamic";
import { Component, type ReactNode } from "react";

/** WebGL can be missing or blocked; the 3D layers are decoration, so fail silently. */
export class Quiet3D extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? null : this.props.children;
  }
}

// three.js stays out of the server bundle and out of the first paint.
export const HeroField = dynamic(() => import("./HeroField"), { ssr: false });
export const RuleTowers = dynamic(() => import("./RuleTowers"), { ssr: false });
