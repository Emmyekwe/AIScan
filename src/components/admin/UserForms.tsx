"use client";

import { useActionState, useEffect, useId, useRef } from "react";
import { createUser, resetUserPassword, type AdminActionState } from "@/app/actions/admin";
import { PasswordField } from "@/components/PasswordField";
import { PASSWORD_MIN } from "@/lib/auth/limits";
import { ActionMessage } from "@/components/ActionButton";

const HINT = `At least ${PASSWORD_MIN} characters.`;

export function CreateUserForm() {
  const [state, action, pending] = useActionState<AdminActionState, FormData>(createUser, {});
  const ids = { email: useId(), emailErr: useId(), role: useId() };
  const emailRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const fe = state.fieldErrors ?? {};

  useEffect(() => {
    if (state.fieldErrors?.email) emailRef.current?.focus();
    else if (state.fieldErrors?.password) passwordRef.current?.focus();
  }, [state]);

  return (
    <form action={action} noValidate className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-start">
      <div>
        <label htmlFor={ids.email} className="mb-1.5 block text-sm font-medium">
          Email
        </label>
        <input
          ref={emailRef}
          id={ids.email}
          key={state.values?.email}
          defaultValue={state.values?.email}
          name="email"
          type="email"
          autoComplete="off"
          spellCheck={false}
          required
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
      <PasswordField name="password" label="Temporary password" autoComplete="new-password" hint={HINT} error={fe.password} inputRef={passwordRef} />
      <div>
        <label htmlFor={ids.role} className="mb-1.5 block text-sm font-medium">
          Role
        </label>
        <select id={ids.role} name="role" key={state.values?.role} defaultValue={state.values?.role ?? "user"} className="field h-10 pr-8">
          <option value="user">User</option>
          <option value="admin">Admin</option>
        </select>
      </div>
      <div className="sm:col-span-3">
        <button type="submit" className="btn-primary" disabled={pending}>
          {pending ? "Creating…" : "Create account"}
        </button>
        <div className="mt-2">
          <ActionMessage state={state} />
        </div>
      </div>
    </form>
  );
}

export function ResetPasswordForm({ userId, email }: { userId: string; email: string }) {
  const [state, action, pending] = useActionState<AdminActionState, FormData>(resetUserPassword, {});
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (state.fieldErrors?.password) ref.current?.focus();
  }, [state]);
  return (
    <form action={action} noValidate className="max-w-sm space-y-3">
      <input type="hidden" name="userId" value={userId} />
      {/* Lets password managers file the new password under the right account. */}
      <input type="hidden" name="username" autoComplete="username" value={email} />
      <PasswordField
        name="password"
        label="New password"
        autoComplete="new-password"
        hint={`${HINT} They will be signed out everywhere.`}
        error={state.fieldErrors?.password}
        inputRef={ref}
      />
      <button type="submit" className="btn-secondary" disabled={pending}>
        {pending ? "Saving…" : "Set password"}
      </button>
      <ActionMessage state={state} />
    </form>
  );
}
