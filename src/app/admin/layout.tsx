import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { AdminNav } from "@/components/admin/AdminNav";
import { PageHero } from "@/components/PageHero";
import { getCurrentUser } from "@/lib/auth/session";

export const metadata: Metadata = { title: { default: "Admin", template: "%s | Admin | ScanAI" } };

export default async function AdminLayout({ children }: LayoutProps<"/admin">) {
  // Signed-in non-admins get a 404. Signed-out visitors fall through to the
  // page, whose requireAdmin() redirects to sign-in with the exact path to
  // return to (a layout cannot see the current path). Every page and every
  // admin action checks the role again: a layout is not a security boundary.
  const user = await getCurrentUser();
  if (!user) return children;
  if (user.role !== "admin") notFound();
  return (
    <div className="space-y-8">
      <PageHero title="Admin" lead="Usage across every account, and the tools to manage accounts, scans and settings.">
        <AdminNav />
      </PageHero>
      {children}
    </div>
  );
}
