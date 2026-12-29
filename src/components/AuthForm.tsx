"use client";

import Link from "next/link";
import { useActionState, useEffect, useId, useRef } from "react";
import { signIn, signUp, type AuthFormState } from "@/app/actions/auth";
import { PASSWORD_MIN } from "@/lib/auth/limits";

const COPY = {
  signin: { submit: "Sign in", pending: "Signing in…", switchText: "New to ScanAI?", switchLink: "Create an account" },
  signup: { submit: "Create account", pending: "Creating account…", switchText: "Already have an account?", switchLink: "Sign in" },
} as const;

export function AuthForm({ mode, next, switchHref }: { mode: "signin" | "signup"; next: string; switchHref: string }) {
  const [state, action, pending] = useActionState<AuthFormState, FormData>(mode === "signin" ? signIn : signUp, {});
  const ids = { email: useId(), emailErr: useId(), password: useId(), passwordHint: useId(), passwordErr: useId(), formErr: useId(), termsErr: useId() };
  const emailRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const termsRef = useRef<HTMLInputElement>(null);
  const c = COPY[mode];
  const fe = state.fieldErrors ?? {};

  // After a failed submit, move focus to the first field that needs fixing.
  useEffect(() => {
    if (state.fieldErrors?.email) emailRef.current?.focus();
    else if (state.fieldErrors?.password || state.error) passwordRef.current?.focus();
    else if (state.fieldErrors?.terms) termsRef.current?.focus();
  }, [state]);

  const passwordDescribedBy = [mode === "signup" ? ids.passwordHint : null, fe.password ? ids.passwordErr : null].filter(Boolean).join(" ") || undefined;

  return (
    <form action={action} className="space-y-5" noValidate aria-describedby={state.error ? ids.formErr : undefined}>
      <input type="hidden" name="next" value={next} />

      {state.error && (
        <p id={ids.formErr} role="alert" className="border-l-2 border-sev-critical bg-sev-critical-bg px-3 py-2 text-sm text-sev-critical">
          {state.error}
        </p>
      )}

      <div>
        <label htmlFor={ids.email} className="mb-1.5 block text-sm font-medium">
          Email
        </label>
        <input
          ref={emailRef}
          id={ids.email}
          name="email"
          type="email"
          autoComplete="email"
          inputMode="email"
          spellCheck={false}
          required
          defaultValue={state.email}
          // Remount when the server echoes the email back, so the field shows it.
          key={state.email}
          aria-invalid={!!fe.email || undefined}
          aria-describedby={fe.email ? ids.emailErr : undefined}
          className="field h-10"
        />
        {fe.email && (
          <p id={ids.emailErr} className="mt-1.5 text-sm text-sev-critical">
            {fe.email}
          </p>
        )}
      </div>

      <div>
        <label htmlFor={ids.password} className="mb-1.5 block text-sm font-medium">
          Password
        </label>
        <input
          ref={passwordRef}
          id={ids.password}
          name="password"
          type="password"
          autoComplete={mode === "signin" ? "current-password" : "new-password"}
          required
          minLength={mode === "signup" ? PASSWORD_MIN : undefined}
          aria-invalid={!!fe.password || undefined}
          aria-describedby={passwordDescribedBy}
          className="field h-10"
        />
        {mode === "signup" && (
          <p id={ids.passwordHint} className="mt-1.5 text-sm text-muted">
            At least {PASSWORD_MIN} characters. A short phrase is easier to remember than a complex word.
          </p>
        )}
        {fe.password && (
          <p id={ids.passwordErr} className="mt-1.5 text-sm text-sev-critical">
            {fe.password}
          </p>
        )}
      </div>

      {mode === "signup" && (
        <div>
          <label className="flex items-start gap-2.5 text-sm">
            <input
              ref={termsRef}
              type="checkbox"
              name="acceptTerms"
              required
              aria-invalid={!!fe.terms || undefined}
              aria-describedby={fe.terms ? ids.termsErr : undefined}
              className="mt-0.5 accent-ink"
            />
            <span>
              I agree to the{" "}
              <Link href="/terms" target="_blank" className="font-medium text-accent underline underline-offset-2">
                Terms of Use
              </Link>{" "}
              and have read the{" "}
              <Link href="/privacy" target="_blank" className="font-medium text-accent underline underline-offset-2">
                Privacy Policy
              </Link>
              . I will only scan websites I own or have permission to test.
            </span>
          </label>
          {fe.terms && (
            <p id={ids.termsErr} className="mt-1.5 text-sm text-sev-critical">
              {fe.terms}
            </p>
          )}
        </div>
      )}

      <button type="submit" className="btn-primary h-10 w-full text-[15px]" disabled={pending}>
        {pending ? c.pending : c.submit}
      </button>

      <p className="text-center text-sm text-ink-2">
        {c.switchText}{" "}
        <Link href={switchHref} replace scroll={false} className="font-medium text-accent underline underline-offset-2">
          {c.switchLink}
        </Link>
      </p>
    </form>
  );
}
