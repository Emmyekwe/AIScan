"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

export type Viewer = "guest" | "user" | "admin";

/**
 * Who sees each link: signed-out visitors never see Scan, signed-in users see
 * only Scan, and admins see everything.
 */
const LINKS: Array<{ href: string; label: string; className?: string; for: Viewer[] }> = [
  // The ScanAI logo already links home, so phones drop this link to save room.
  { href: "/", label: "Home", className: "hidden sm:inline-flex", for: ["guest", "admin"] },
  { href: "/scan", label: "Scan", for: ["user", "admin"] },
  { href: "/rules", label: "Rules", for: ["guest", "admin"] },
  { href: "/admin", label: "Admin", for: ["admin"] },
];

function isActive(href: string, pathname: string): boolean {
  if (href === "/") return pathname === "/";
  // Results pages (/scans/[id]) belong to the Scan section.
  if (href === "/scan") return pathname === "/scan" || pathname.startsWith("/scans/");
  return pathname.startsWith(href);
}

export function NavLinks({ viewer }: { viewer: Viewer }) {
  const pathname = usePathname();
  return (
    <nav aria-label="Primary">
      <ul className="flex items-center sm:gap-1">
        {LINKS.filter((l) => l.for.includes(viewer)).map((l) => {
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
