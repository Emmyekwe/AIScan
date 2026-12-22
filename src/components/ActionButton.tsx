"use client";

import { useActionState, useEffect, useId, useRef, useState } from "react";

export interface ActionResult {
  ok?: string;
  error?: string;
}

type Action = (state: ActionResult, form: FormData) => Promise<ActionResult>;

interface Props {
  action: Action;
  /** Hidden inputs sent with the form, e.g. the id of the record to change. */
  fields?: Record<string, string>;
  label: string;
  pendingLabel?: string;
  /** Destructive or hard-to-undo actions ask once more before they run. */
  confirm?: { prompt: string; confirmLabel: string };
  tone?: "default" | "danger";
}

/**
 * One button that runs one Server Action and reports the outcome in place.
 * Works as a two-step confirm when `confirm` is given: the first press only
 * reveals the consequence and a confirm button, which receives focus.
 */
export function ActionButton({ action, fields = {}, label, pendingLabel, confirm, tone = "default" }: Props) {
  const [state, formAction, pending] = useActionState<ActionResult, FormData>(action, {});
  const [armed, setArmed] = useState(false);
  const [seen, setSeen] = useState(state);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const promptId = useId();

  // Disarm once a result arrives (adjusting state during render, not in an effect).
  if (seen !== state) {
    setSeen(state);
    setArmed(false);
  }

  useEffect(() => {
    if (armed) confirmRef.current?.focus();
  }, [armed]);

  const danger = tone === "danger";
  const base = danger ? "btn-secondary border-sev-critical/50 text-sev-critical hover:border-sev-critical" : "btn-secondary";

  return (
    <form action={formAction} className="space-y-2">
      {Object.entries(fields).map(([k, v]) => (
        <input key={k} type="hidden" name={k} value={v} />
      ))}
      {confirm && armed ? (
        <div className={`space-y-2 border-l-2 px-3 py-2 ${danger ? "border-sev-critical bg-sev-critical-bg" : "border-ink bg-sunken"}`}>
          <p id={promptId} className="text-sm">
            {confirm.prompt}
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              ref={confirmRef}
              type="submit"
              aria-describedby={promptId}
              disabled={pending}
              className={danger ? "btn-primary border-sev-critical bg-sev-critical hover:bg-sev-critical/90" : "btn-primary"}
            >
              {pending ? (pendingLabel ?? "Working…") : confirm.confirmLabel}
            </button>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => {
                setArmed(false);
                // Return focus to where the user started.
                requestAnimationFrame(() => triggerRef.current?.focus());
              }}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <button
          ref={triggerRef}
          type={confirm ? "button" : "submit"}
          onClick={confirm ? () => setArmed(true) : undefined}
          disabled={pending}
          className={base}
        >
          {pending ? (pendingLabel ?? "Working…") : label}
        </button>
      )}
      <ActionMessage state={state} />
    </form>
  );
}

/** Outcome text. The status region is always rendered so screen readers announce changes to it. */
export function ActionMessage({ state }: { state: ActionResult }) {
  return (
    <>
      <p role="status" className="text-sm text-ok empty:hidden">
        {state.ok}
      </p>
      {state.error && (
        <p role="alert" className="text-sm text-sev-critical">
          {state.error}
        </p>
      )}
    </>
  );
}
