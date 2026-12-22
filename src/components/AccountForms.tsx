"use client";

import { useActionState, useEffect, useRef } from "react";
import { changePassword, type AccountActionState } from "@/app/actions/account";
import { ActionMessage } from "@/components/ActionButton";
import { PasswordField } from "@/components/PasswordField";
import { PASSWORD_MIN } from "@/lib/auth/limits";

export function ChangePasswordForm({ email }: { email: string }) {
  const [state, action, pending] = useActionState<AccountActionState, FormData>(changePassword, {});
  const currentRef = useRef<HTMLInputElement>(null);
  const nextRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (state.fieldErrors?.current) currentRef.current?.focus();
    else if (state.fieldErrors?.next) nextRef.current?.focus();
  }, [state]);
  return (
    <form action={action} noValidate className="max-w-sm space-y-4">
      <input type="hidden" name="username" autoComplete="username" value={email} />
      <PasswordField name="current" label="Current password" autoComplete="current-password" error={state.fieldErrors?.current} inputRef={currentRef} />
      <PasswordField
        name="next"
        label="New password"
        autoComplete="new-password"
        hint={`At least ${PASSWORD_MIN} characters. Other devices will be signed out.`}
        error={state.fieldErrors?.next}
        inputRef={nextRef}
      />
      <button type="submit" className="btn-primary" disabled={pending}>
        {pending ? "Saving…" : "Change password"}
      </button>
      <ActionMessage state={state} />
    </form>
  );
}
