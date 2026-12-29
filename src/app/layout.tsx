import type { Metadata } from "next";
import { IBM_Plex_Mono, IBM_Plex_Sans } from "next/font/google";
import Image from "next/image";
import Link from "next/link";
import { connection } from "next/server";
import { Suspense } from "react";
import { signOut } from "@/app/actions/auth";
import { AuthLinks } from "@/components/AuthLinks";
import { AuthModal } from "@/components/AuthModal";
import { NavLinks } from "@/components/NavLinks";
import { getCurrentUser } from "@/lib/auth/session";
import "./globals.css";

const plexSans = IBM_Plex_Sans({ variable: "--font-plex-sans", subsets: ["latin"], weight: ["400", "500", "600", "700"] });
const plexMono = IBM_Plex_Mono({ variable: "--font-plex-mono", subsets: ["latin"], weight: ["400", "500", "600"] });

export const metadata: Metadata = {
  title: { default: "ScanAI", template: "%s | ScanAI" },
  description: "Scan websites, AI endpoints, configs and code for OWASP LLM Top 10 risks, with step-by-step fixes.",
};

export default async function RootLayout({ children }: LayoutProps<"/">) {
  // Render per request so src/proxy.ts can stamp a fresh CSP nonce on every page.
  await connection();
  const user = await getCurrentUser();
  return (
    <html lang="en" className={`${plexSans.variable} ${plexMono.variable}`}>
      <body className="min-h-dvh">
        <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:bg-ink focus:px-3 focus:py-2 focus:text-white">
          Skip to content
        </a>
        <header className="sticky top-0 z-50 border-b border-white/10 bg-ink text-white">
          <div className="mx-auto flex h-12 max-w-[1240px] items-center justify-between gap-2 px-3 sm:px-5">
            <Link href="/" className="flex items-center gap-2 text-[15px] font-semibold tracking-tight">
              <Image src="/logo.png" alt="" width={28} height={28} priority className="size-7" />
              {/* Phones show only the mark; the name stays available to screen readers. */}
              <span className="max-sm:sr-only">ScanAI</span>
            </Link>
            <div className="flex items-center gap-1 sm:gap-3">
              <NavLinks viewer={!user ? "guest" : user.role === "admin" ? "admin" : "user"} />
              {user ? (
                <form action={signOut} className="flex items-center gap-2 border-l border-white/20 pl-2 sm:gap-3 sm:pl-3">
                  <Link
                    href="/account"
                    className="max-w-50 truncate text-sm whitespace-nowrap text-white/70 underline-offset-2 hover:text-white hover:underline"
                    aria-label={`Account (${user.email})`}
                    title={user.email}
                  >
                    <span className="md:hidden">Account</span>
                    <span className="hidden md:inline">{user.email}</span>
                  </Link>
                  <button type="submit" className="h-8 cursor-pointer rounded-md border border-white/30 px-2 text-sm whitespace-nowrap text-white hover:border-white sm:px-2.5">
                    Sign out
                  </button>
                </form>
              ) : (
                <AuthLinks />
              )}
            </div>
          </div>
        </header>
        <main id="main" className="mx-auto max-w-[1240px] px-5 pt-8 pb-20">
          {children}
        </main>
        {/* Sign-in and sign-up open here, over the current page, from ?auth=signin|signup. */}
        <Suspense fallback={null}>
          <AuthModal signedIn={!!user} />
        </Suspense>
        <footer className="border-t border-rule">
          <div className="mx-auto flex max-w-[1240px] flex-wrap items-center justify-between gap-2 px-5 py-4 text-xs text-muted">
            <span>Findings map to the OWASP Top 10 for LLM Applications (2025).</span>
            <span>Only scan systems you are authorised to test.</span>
            <nav aria-label="Legal" className="flex gap-4">
              <Link href="/privacy" className="underline-offset-2 hover:text-ink hover:underline">
                Privacy Policy
              </Link>
              <Link href="/terms" className="underline-offset-2 hover:text-ink hover:underline">
                Terms &amp; Disclaimer
              </Link>
            </nav>
            <span>Built by emmyekwe</span>
          </div>
        </footer>
      </body>
    </html>
  );
}
