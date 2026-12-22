"use client";

import { useState } from "react";

interface Item {
  id: string;
  title: string;
  priority: string;
  count: number;
  done: boolean;
}

const PRIORITY_STYLE: Record<string, string> = {
  P0: "bg-sev-critical text-white",
  P1: "bg-sev-high text-white",
  P2: "bg-sev-medium text-white",
  P3: "bg-sev-low text-white",
};

export function Checklist({ scanId, items: initial }: { scanId: string; items: Item[] }) {
  const [items, setItems] = useState(initial);
  const [error, setError] = useState<string | null>(null);
  // Items with a save in flight. Blocking re-toggles avoids out-of-order PATCHes leaving the server out of sync.
  const [saving, setSaving] = useState<Set<string>>(() => new Set());
  const done = items.filter((i) => i.done).length;

  async function toggle(id: string, value: boolean) {
    // Not `disabled`: disabling a focused checkbox drops keyboard focus to <body>.
    if (saving.has(id)) return;
    setItems((list) => list.map((i) => (i.id === id ? { ...i, done: value } : i)));
    setSaving((s) => new Set(s).add(id));
    setError(null);
    const res = await fetch(`/api/scans/${scanId}/checklist`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ itemId: id, done: value }) }).catch(() => null);
    if (!res?.ok) {
      setItems((list) => list.map((i) => (i.id === id ? { ...i, done: !value } : i)));
      setError("Could not save. Try again.");
    }
    setSaving((s) => {
      const next = new Set(s);
      next.delete(id);
      return next;
    });
  }

  return (
    <section aria-labelledby="checklist-heading" className="panel">
      <header className="flex items-center justify-between border-b border-rule px-4 py-3">
        <h2 id="checklist-heading" className="text-sm font-semibold">
          Remediation checklist
        </h2>
        <span className="font-mono text-xs text-muted">
          {done}/{items.length} done
        </span>
      </header>
      {items.length === 0 ? (
        <p className="px-4 py-4 text-sm text-muted">Nothing to remediate.</p>
      ) : (
        <ul className="divide-y divide-rule">
          {items.map((i) => (
            <li key={i.id}>
              <label className="flex cursor-pointer items-start gap-3 px-4 py-2.5 hover:bg-paper">
                <input type="checkbox" checked={i.done} aria-busy={saving.has(i.id) || undefined} onChange={(e) => toggle(i.id, e.target.checked)} className="mt-0.5 accent-ink" />
                <span className={`inline-flex h-5 shrink-0 items-center px-1.5 font-mono text-[10px] font-semibold ${PRIORITY_STYLE[i.priority] ?? "bg-sunken"}`}>{i.priority}</span>
                <span className={`text-sm leading-snug ${i.done ? "text-muted line-through" : ""}`}>
                  {i.title}
                  {i.count > 1 && <span className="ml-1 font-mono text-xs text-muted">×{i.count}</span>}
                </span>
              </label>
            </li>
          ))}
        </ul>
      )}
      {error && (
        <p role="alert" className="border-t border-rule px-4 py-2 text-xs text-sev-critical">
          {error}
        </p>
      )}
    </section>
  );
}
