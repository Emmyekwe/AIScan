"use client";

import { useId } from "react";

interface Props {
  name: string;
  label: string;
  autoComplete: "current-password" | "new-password";
  error?: string;
  hint?: string;
  inputRef?: React.Ref<HTMLInputElement>;
}

/** Labelled password input with its hint and error wired up for screen readers. */
export function PasswordField({ name, label, autoComplete, error, hint, inputRef }: Props) {
  const id = useId();
  const hintId = `${id}-hint`;
  const errId = `${id}-err`;
  const describedBy = [hint ? hintId : null, error ? errId : null].filter(Boolean).join(" ") || undefined;
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-sm font-medium">
        {label}
      </label>
      <input
        ref={inputRef}
        id={id}
        name={name}
        type="password"
        autoComplete={autoComplete}
        required
        aria-invalid={!!error || undefined}
        aria-describedby={describedBy}
        className="field h-10"
      />
      {hint && (
        <p id={hintId} className="mt-1.5 text-sm text-muted">
          {hint}
        </p>
      )}
      {error && (
        <p id={errId} className="mt-1.5 text-sm text-sev-critical">
          {error}
        </p>
      )}
    </div>
  );
}
