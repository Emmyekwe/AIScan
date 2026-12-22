"use client";

import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useId, useRef } from "react";
import { AuthForm } from "./AuthForm";

export type AuthMode = "signin" | "signup";

/** Query parameters that drive the modal; any page can open it with ?auth=signin|signup&next=/path. */
export const AUTH_PARAM = "auth";
export const NEXT_PARAM = "next";

export function authHref(pathname: string, mode: AuthMode, next?: string): string {
  const qs = new URLSearchParams({ [AUTH_PARAM]: mode });
  if (next) qs.set(NEXT_PARAM, next);
  return `${pathname}?${qs}`;
}

const COPY: Record<AuthMode, { title: string; lead: string }> = {
  signin: { title: "Sign in to ScanAI", lead: "Sign in to run scans and see your results." },
  signup: {
    title: "Create your ScanAI account",
    lead: "You need an account to run scans. Your scans and results are visible only to you.",
  },
};

/**
 * Sign-in and sign-up live in a modal over whatever page you are on, opened
 * by the URL (?auth=…), so a link, the back button and the server's
 * "sign in first" redirect all work. Signed-in visitors never see it.
 */
export function AuthModal({ signedIn }: { signedIn: boolean }) {
  const params = useSearchParams();
  const pathname = usePathname();
  const raw = params.get(AUTH_PARAM);
  const mode: AuthMode | null = raw === "signin" || raw === "signup" ? raw : null;
  if (signedIn || !mode) return null;

  // Where to go afterwards: the requested page, else stay here. From the home page, leave it empty so the
  // server picks by role (admins to the dashboard, everyone else to the scanner).
  const rest = new URLSearchParams(params);
  rest.delete(AUTH_PARAM);
  rest.delete(NEXT_PARAM);
  const here = rest.size ? `${pathname}?${rest}` : pathname;
  const next = params.get(NEXT_PARAM) ?? (pathname === "/" ? "" : here);

  return <AuthDialog mode={mode} next={next} closeHref={here} pathname={pathname} />;
}

function AuthDialog({ mode, next, closeHref, pathname }: { mode: AuthMode; next: string; closeHref: string; pathname: string }) {
  const ref = useRef<HTMLDialogElement>(null);
  const router = useRouter();
  const titleId = useId();
  const copy = COPY[mode];

  const dismiss = useCallback(() => router.replace(closeHref, { scroll: false }), [router, closeHref]);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    // The server renders it open (so it works before scripts load); reopen as a true modal.
    if (d.open) d.close();
    d.showModal();
    const onCancel = (e: Event) => {
      e.preventDefault();
      dismiss();
    };
    // Browsers may close it themselves (repeated Esc); keep the URL in step.
    const onClose = () => {
      if (!d.open) dismiss();
    };
    d.addEventListener("cancel", onCancel);
    d.addEventListener("close", onClose);
    return () => {
      d.removeEventListener("cancel", onCancel);
      d.removeEventListener("close", onClose);
      if (d.open) d.close();
    };
  }, [dismiss]);

  return (
    <dialog
      ref={ref}
      open
      aria-labelledby={titleId}
      className="auth-dialog"
      // A click on the backdrop lands on the dialog element itself.
      onClick={(e) => {
        if (e.target === e.currentTarget) dismiss();
      }}
    >
      <div className="relative p-6 sm:p-8">
        <h2 id={titleId} className="pr-10 text-[26px] leading-tight font-semibold tracking-tight">
          {copy.title}
        </h2>
        <p className="mt-2 text-[15px] leading-relaxed text-ink-2">{copy.lead}</p>
        <div className="mt-6">
          <AuthForm key={mode} mode={mode} next={next} switchHref={authHref(pathname, mode === "signin" ? "signup" : "signin", next)} />
        </div>
        {/* Last in the DOM so the email field, not this, takes focus when the modal opens. */}
        <button
          type="button"
          onClick={dismiss}
          aria-label="Close"
          className="absolute top-4 right-4 inline-flex size-9 cursor-pointer items-center rounded-md justify-center text-muted transition-colors hover:bg-sunken hover:text-ink"
        >
          <svg aria-hidden="true" viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
            <path d="M6 6l12 12M18 6 6 18" />
          </svg>
        </button>
      </div>
    </dialog>
  );
}
