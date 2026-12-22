"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const LINKS = [
  // The ScanAI logo already links home, so phones drop this link to save room.
  { href: "/", label: "Home", className: "hidden sm:inline-flex" },
  { href: "/scan", label: "Scan" },
  { href: "/rules", label: "Rules" },
  { href: "/admin", label: "Admin", adminOnly: true },
];

function isActive(href: string, pathname: string): boolean {
  if (href === "/") return pathname === "/";
  // Results pages (/scans/[id]) belong to the Scan section.
  if (href === "/scan") return pathname === "/scan" || pathname.startsWith("/scans/");
  return pathname.startsWith(href);
}

export function NavLinks({ isAdmin }: { isAdmin: boolean }) {
  const pathname = usePathname();
  return (
    <nav aria-label="Primary">
      <ul className="flex items-center sm:gap-1">
        {LINKS.filter((l) => isAdmin || !l.adminOnly).map((l) => {
          const active = isActive(l.href, pathname);
          return (
            <li key={l.href} className={l.className}>
              <Link
                href={l.href}
                aria-current={active ? "page" : undefined}
                className={`inline-flex h-12 items-center border-b-2 px-1.5 text-sm sm:px-3 ${active ? "border-white text-white" : "border-transparent text-white/70 hover:text-white"}`}
              >
                {l.label}
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
