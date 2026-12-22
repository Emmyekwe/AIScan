"use client";

import { useEffect, useRef, useState } from "react";

export function CopyButton({ text, label = "Copy", className = "" }: { text: string; label?: string; className?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  // The drawer can close while the reset timer is pending.
  useEffect(() => () => clearTimeout(timer.current), []);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 1600);
  }

  return (
    <>
      <button type="button" onClick={copy} className={`btn-secondary h-7 px-2 text-xs ${className}`}>
        {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}
      </button>
      {/* Live regions on the button itself are announced inconsistently; a separate status region is reliable. */}
      <span role="status" className="sr-only">
        {state === "copied" ? "Copied to clipboard" : state === "failed" ? "Copy failed" : ""}
      </span>
    </>
  );
}
