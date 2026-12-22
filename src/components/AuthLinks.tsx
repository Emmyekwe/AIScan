"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { authHref } from "./AuthModal";

/** Header links that open the sign-in / sign-up modal over the current page. */
export function AuthLinks() {
  const pathname = usePathname();
  return (
    <div className="flex items-center gap-2 border-l border-white/20 pl-2 sm:pl-3">
      <Link href={authHref(pathname, "signin")} scroll={false} className="px-1 text-sm text-white/80 hover:text-white">
        Sign in
      </Link>
      <Link
        href={authHref(pathname, "signup")}
        scroll={false}
        className="hidden h-8 items-center rounded-md bg-white px-2.5 text-sm font-medium text-ink hover:bg-white/90 sm:inline-flex"
      >
        Create account
      </Link>
    </div>
  );
}
